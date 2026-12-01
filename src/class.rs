use serde::{Deserialize, Serialize};

/// The `class` column of dependencies.csv.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Class {
    /// Broken by a quantum adversary (syscalls, counted precompile rows).
    QuantumVulnerable,
    /// Might be vulnerable; needs a person to look.
    Review,
    /// A post-quantum table (ML-DSA, ML-KEM, FN-DSA) found in data.
    PqImplementation,
    /// Not vulnerable itself, but a sign of a design that usually is.
    Marker,
    /// A PQ constant as an immediate, with no table: a lead, nothing more.
    Weak,
    /// Known and irrelevant to PQ; never written as a row.
    Benign,
    /// A syscall missing from the table.
    Unknown,
}

impl Class {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::QuantumVulnerable => "quantum_vulnerable",
            Self::Review => "review",
            Self::PqImplementation => "pq_implementation",
            Self::Marker => "marker",
            Self::Weak => "weak",
            Self::Benign => "benign",
            Self::Unknown => "unknown",
        }
    }

    /// Classes included by the profile command.
    pub fn flags_program(self) -> bool {
        matches!(
            self,
            Class::QuantumVulnerable | Class::Review | Class::PqImplementation
        )
    }
}
