use serde::{Deserialize, Serialize, Serializer};
use std::fmt;

/// The `class` column of dependencies.csv.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Class {
    /// Broken by a quantum adversary (syscalls, counted precompile rows).
    QuantumVulnerable,
    /// A post-quantum table (ML-DSA, ML-KEM, FN-DSA) found in data.
    PqImplementation,
    /// A syscall missing from the table.
    Unknown,
}

impl Class {
    pub fn as_str(self) -> &'static str {
        match self {
            Class::QuantumVulnerable => "quantum_vulnerable",
            Class::PqImplementation => "pq_implementation",
            Class::Unknown => "unknown",
        }
    }
}

/// How sure the scanner is that the evidence means what its class says. Declared strongest first.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Confidence {
    /// The class's operation was found in reachable code.
    Confirmed,
    /// The class's own primitive is present, but its use couldn't be established.
    Review,
    /// Not the class's primitive, only correlated with it.
    Weak,
}

impl Confidence {
    pub fn as_str(self) -> &'static str {
        match self {
            Confidence::Confirmed => "confirmed",
            Confidence::Review => "review",
            Confidence::Weak => "weak",
        }
    }
}

macro_rules! text {
    ($t:ty) => {
        impl fmt::Display for $t {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str(self.as_str())
            }
        }
        impl Serialize for $t {
            fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
                s.serialize_str(self.as_str())
            }
        }
    };
}

text!(Class);
text!(Confidence);

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn spellings_round_trip() {
        use Class::*;
        use Confidence::*;
        for c in [QuantumVulnerable, PqImplementation, Unknown] {
            assert_eq!(
                serde_json::from_str::<Class>(&format!("\"{c}\"")).unwrap(),
                c
            );
        }
        for c in [Confirmed, Review, Weak] {
            assert_eq!(
                serde_json::from_str::<Confidence>(&format!("\"{c}\"")).unwrap(),
                c
            );
        }
        assert!(Confirmed < Review && Review < Weak);
    }
}
