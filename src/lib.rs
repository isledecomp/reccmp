use pyo3::prelude::*;

mod difflib;
mod py_difflib;

#[pymodule]
mod _native {
    #[pymodule_export]
    use crate::py_difflib::SequenceMatcher;
}
