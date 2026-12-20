use pyo3::intern;
use pyo3::prelude::*;
use pyo3::types::PyString;

use crate::difflib::{Matcher, Opcode, Tag, get_opcodes, get_ratio};

fn tag_name<'py>(tag: Tag, py: Python<'py>) -> Bound<'py, PyString> {
    match tag {
        Tag::Equal => intern!(py, "equal"),
        Tag::Replace => intern!(py, "replace"),
        Tag::Delete => intern!(py, "delete"),
        Tag::Insert => intern!(py, "insert"),
    }
    .clone()
}

/// Port of Python `difflib.SequenceMatcher` but only the parts we use:
/// - Supports only `Sequence[str]`, versus any sequence of `collections.abc.Hashable`.
/// - Drops the parameters `is_junk` and `autojunk`.
#[pyclass(frozen, module = "reccmp._native")]
pub struct SequenceMatcher {
    opcodes: Vec<Opcode>,
    ratio: f64,
}

#[pymethods]
impl SequenceMatcher {
    #[new]
    fn new(a: Vec<Bound<PyString>>, b: Vec<Bound<PyString>>) -> PyResult<Self> {
        let a_text = a
            .iter()
            .map(|s| s.to_str())
            .collect::<PyResult<Vec<&str>>>()?;
        let b_text = b
            .iter()
            .map(|s| s.to_str())
            .collect::<PyResult<Vec<&str>>>()?;
        let blocks = Matcher::new(&a_text, &b_text).get_matching_blocks();
        Ok(Self {
            opcodes: get_opcodes(&blocks, a.len(), b.len()),
            ratio: get_ratio(&blocks, a.len(), b.len()),
        })
    }

    fn get_opcodes<'py>(
        &self,
        py: Python<'py>,
    ) -> Vec<(Bound<'py, PyString>, usize, usize, usize, usize)> {
        self.opcodes
            .iter()
            .map(|op| {
                (
                    tag_name(op.tag, py),
                    op.a.start,
                    op.a.end,
                    op.b.start,
                    op.b.end,
                )
            })
            .collect()
    }

    fn ratio(&self) -> f64 {
        self.ratio
    }
}
