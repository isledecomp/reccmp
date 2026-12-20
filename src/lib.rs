use pyo3::prelude::*;

mod difflib;

#[pymodule]
mod _native {
    #[pymodule_export]
    use crate::difflib::SequenceMatcher;
}
