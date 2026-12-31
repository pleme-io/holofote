use std::fmt;

use serde::{Serialize, Serializer};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Comparison {
    GreaterThan,
    LessThan,
    EqualTo,
    NotEqualTo,
}

impl Comparison {
    pub const ALL: [Self; 4] = [
        Self::GreaterThan,
        Self::LessThan,
        Self::EqualTo,
        Self::NotEqualTo,
    ];

    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::GreaterThan => "greater than",
            Self::LessThan => "less than",
            Self::EqualTo => "equal to",
            Self::NotEqualTo => "not equal to",
        }
    }

    #[must_use]
    pub const fn holds(self, count: u64, threshold: u64) -> bool {
        match self {
            Self::GreaterThan => count > threshold,
            Self::LessThan => count < threshold,
            Self::EqualTo => count == threshold,
            Self::NotEqualTo => count != threshold,
        }
    }

    fn parse(text: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|c| c.as_str() == text)
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Condition {
    Events {
        comparison: Comparison,
        threshold: u64,
    },
    Always,
    Unjudged(String),
}

impl Condition {
    #[must_use]
    pub fn parse(kind: &str, comparator: &str, threshold: &str) -> Self {
        let kind = kind.trim();
        if kind == "always" {
            return Self::Always;
        }
        match (
            kind,
            Comparison::parse(comparator.trim()),
            threshold.trim().parse().ok(),
        ) {
            ("number of events", Some(comparison), Some(threshold)) => Self::Events {
                comparison,
                threshold,
            },
            _ => Self::Unjudged(
                [kind, comparator.trim(), threshold.trim()]
                    .into_iter()
                    .filter(|part| !part.is_empty())
                    .collect::<Vec<_>>()
                    .join(" "),
            ),
        }
    }

    #[must_use]
    pub const fn met_by(&self, count: u64) -> Option<bool> {
        match self {
            Self::Events {
                comparison,
                threshold,
            } => Some(comparison.holds(count, *threshold)),
            Self::Always => Some(count > 0),
            Self::Unjudged(_) => None,
        }
    }
}

impl fmt::Display for Condition {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Events {
                comparison,
                threshold,
            } => write!(f, "number of events {} {threshold}", comparison.as_str()),
            Self::Always => f.write_str("always"),
            Self::Unjudged(text) => f.write_str(text),
        }
    }
}

impl Serialize for Condition {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        s.collect_str(self)
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Rule {
    pub name: String,
    pub severity: Option<u64>,
    pub actions: Vec<String>,
    pub realtime: bool,
    pub condition: Condition,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Run {
    pub label: String,
    pub done: bool,
    pub realtime: bool,
    pub count: u64,
    pub started: Option<u64>,
    pub updated: Option<u64>,
}

#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct AlertRun {
    pub name: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub severity: Option<u64>,
    pub actions: Vec<String>,
    pub realtime: bool,
    pub condition: Condition,
    pub judged: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub last_run_at: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub last_count: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub tripped_at: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub tripped_count: Option<u64>,
}

#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct AlertRunList {
    pub alerts: Vec<AlertRun>,
    pub truncated: bool,
}

pub(crate) fn joined(rules: Vec<Rule>, runs: &[Run]) -> Vec<AlertRun> {
    rules
        .into_iter()
        .map(|rule| {
            let kept: Vec<(u64, u64)> = runs
                .iter()
                .filter(|run| run.label == rule.name && run.done && !run.realtime)
                .filter_map(|run| {
                    let at = if rule.realtime {
                        run.updated
                    } else {
                        run.started.or(run.updated)
                    };
                    Some((at?, run.count))
                })
                .collect();
            let last = kept.iter().max_by_key(|(at, _)| *at);
            let tripped = kept
                .iter()
                .filter(|(_, count)| rule.condition.met_by(*count) == Some(true))
                .max_by_key(|(at, _)| *at);
            AlertRun {
                judged: !matches!(rule.condition, Condition::Unjudged(_)),
                last_run_at: last.map(|(at, _)| *at),
                last_count: last.map(|(_, count)| *count),
                tripped_at: tripped.map(|(at, _)| *at),
                tripped_count: tripped.map(|(_, count)| *count),
                name: rule.name,
                severity: rule.severity,
                actions: rule.actions,
                realtime: rule.realtime,
                condition: rule.condition,
            }
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn rule(condition: Condition, realtime: bool) -> Rule {
        Rule {
            name: "queue".into(),
            severity: Some(5),
            actions: vec!["pager".into()],
            realtime,
            condition,
        }
    }

    fn over(threshold: u64) -> Condition {
        Condition::Events {
            comparison: Comparison::GreaterThan,
            threshold,
        }
    }

    fn run(count: u64, started: u64, updated: u64) -> Run {
        Run {
            label: "queue".into(),
            done: true,
            realtime: false,
            count,
            started: Some(started),
            updated: Some(updated),
        }
    }

    fn one(rule: Rule, runs: &[Run]) -> AlertRun {
        joined(vec![rule], runs).remove(0)
    }

    #[test]
    fn every_comparison_is_read_back_from_its_own_words_and_holds_at_its_edge() {
        for c in Comparison::ALL {
            assert_eq!(Comparison::parse(c.as_str()), Some(c));
        }
        let holds = |c: Comparison| [119, 120, 121].map(|n| c.holds(n, 120));
        assert_eq!(holds(Comparison::GreaterThan), [false, false, true]);
        assert_eq!(holds(Comparison::LessThan), [true, false, false]);
        assert_eq!(holds(Comparison::EqualTo), [false, true, false]);
        assert_eq!(holds(Comparison::NotEqualTo), [true, false, true]);
    }

    #[test]
    fn a_condition_it_cannot_judge_is_said_in_its_own_words_and_never_judged() {
        assert_eq!(
            Condition::parse("number of events", "greater than", "120"),
            over(120)
        );
        assert_eq!(
            Condition::parse("always", "greater than", "0"),
            Condition::Always
        );
        for (kind, comparator, threshold, said) in [
            ("custom", "", "", "custom"),
            ("custom", "greater than", "80", "custom greater than 80"),
            (
                "number of hosts",
                "greater than",
                "2",
                "number of hosts greater than 2",
            ),
            (
                "number of events",
                "rises by",
                "5",
                "number of events rises by 5",
            ),
            (
                "number of events",
                "greater than",
                "",
                "number of events greater than",
            ),
        ] {
            let c = Condition::parse(kind, comparator, threshold);
            assert_eq!(c.to_string(), said);
            assert_eq!(c.met_by(u64::MAX), None, "{said}");
        }
    }

    #[test]
    fn a_scheduled_alert_is_judged_by_its_last_finished_run() {
        let a = one(rule(over(0), false), &[run(3, 100, 101), run(0, 160, 161)]);
        assert_eq!((a.last_run_at, a.last_count), (Some(160), Some(0)));
        assert_eq!((a.tripped_at, a.tripped_count), (Some(100), Some(3)));
        let running = Run {
            done: false,
            ..run(9, 220, 221)
        };
        assert_eq!(one(rule(over(0), false), &[running]).last_run_at, None);
    }

    #[test]
    fn a_real_time_alert_tripped_when_its_kept_copy_was_written() {
        let live = Run {
            done: true,
            realtime: true,
            ..run(0, 100, 900)
        };
        let a = one(
            rule(over(120), true),
            &[live, run(152, 100, 500), run(121, 100, 700)],
        );
        assert_eq!((a.tripped_at, a.tripped_count), (Some(700), Some(121)));
        assert_eq!(a.last_run_at, Some(700));
    }

    #[test]
    fn an_alert_that_never_ran_or_cannot_be_judged_never_looks_tripped() {
        let none = one(rule(over(0), false), &[]);
        assert_eq!((none.last_run_at, none.tripped_at), (None, None));
        assert!(none.judged);
        let custom = one(
            rule(Condition::Unjudged("custom".into()), false),
            &[run(9, 100, 101)],
        );
        assert_eq!((custom.judged, custom.tripped_at), (false, None));
        assert_eq!(custom.last_count, Some(9));
        let other = Run {
            label: "elsewhere".into(),
            ..run(9, 100, 101)
        };
        assert_eq!(one(rule(over(0), false), &[other]).last_run_at, None);
    }
}
