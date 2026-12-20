use std::ops::Range;

use pyo3::intern;
use pyo3::prelude::*;
use pyo3::types::PyString;
use rustc_hash::FxHashMap;

#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
struct Block {
    a: usize,
    b: usize,
    len: usize,
}

#[derive(Clone, Copy)]
enum Tag {
    Equal,
    Replace,
    Delete,
    Insert,
}

impl Tag {
    fn name<'py>(self, py: Python<'py>) -> Bound<'py, PyString> {
        match self {
            Tag::Equal => intern!(py, "equal"),
            Tag::Replace => intern!(py, "replace"),
            Tag::Delete => intern!(py, "delete"),
            Tag::Insert => intern!(py, "insert"),
        }
        .clone()
    }
}

struct Opcode {
    tag: Tag,
    a: Range<usize>,
    b: Range<usize>,
}

impl Opcode {
    fn for_gap(a: Range<usize>, b: Range<usize>) -> Option<Self> {
        let tag = match (a.is_empty(), b.is_empty()) {
            (false, false) => Tag::Replace,
            (false, true) => Tag::Delete,
            (true, false) => Tag::Insert,
            (true, true) => return None,
        };
        Some(Self { tag, a, b })
    }
}

/// Port of Python `difflib.SequenceMatcher` but only the parts we use:
/// - Supports only `Sequence[str]`, versus any sequence of `collections.abc.Hashable`.
/// - Drops the parameters `is_junk` and `autojunk`.
#[pyclass(frozen, module = "reccmp._native")]
pub struct SequenceMatcher {
    opcodes: Vec<Opcode>,
    ratio: f64,
}

struct Matcher {
    /// The unique id of each token in `A`. If the token appears only in `A`, use the `usize::MAX` sentinel.
    a_ids: Vec<usize>,
    /// The unique id of each token in `B`.
    b_ids: Vec<usize>,
    /// Maps the unique ids of tokens to the list of indices in `B` where that token appears.
    positions_in_b: Vec<Vec<usize>>,
    /// Scratch array used in `find_longest_match`.
    runs: Vec<usize>,
}

impl Matcher {
    fn new(a: &[&str], b: &[&str]) -> Self {
        let mut ids: FxHashMap<&str, usize> =
            FxHashMap::with_capacity_and_hasher(b.len(), Default::default());
        let mut positions_in_b: Vec<Vec<usize>> = Vec::new();
        let mut b_ids = Vec::with_capacity(b.len());

        // For each token in `B`:
        for (j, &text) in b.iter().enumerate() {
            // Map each token to a unique id.
            let next_id = ids.len();
            let id = *ids.entry(text).or_insert(next_id);

            // If this is the first time this token appears, add a new row in the token->indices map.
            if id == next_id {
                positions_in_b.push(Vec::new());
            }
            positions_in_b[id].push(j);
            b_ids.push(id);
        }

        let a_ids = a
            .iter()
            .map(|text| ids.get(text).copied().unwrap_or(usize::MAX))
            .collect();

        Self {
            a_ids,
            b_ids,
            positions_in_b,
            runs: vec![0; a.len() + b.len()],
        }
    }

    /// Return the index into `runs` where we record the length of the matching sequence that ends at indices (i, j).
    ///
    /// "Diagonal" refers to how the data appears in a 2-dimensional grid.
    /// For example, consider inputs A: "wxyz" and B: "xyzw". `i` is the index in `A`, `j` is the index in `B`.
    ///
    ///             j=0  j=1  j=2  j=3
    ///             "x"  "y"  "z"  "w"
    ///  i=0  "w"    .    .    .    1
    ///  i=1  "x"    1    .    .    .
    ///  i=2  "y"    .    2    .    .
    ///  i=3  "z"    .    .    3    .
    ///
    /// The value in cell (i, j) can be:
    ///
    ///   0: if A[i] != B[j]
    ///   1: for the start of a common subsequence
    ///   1 + (i - 1, j - 1): for a subsequence in progress
    ///
    /// In this example, the longest subsequence spans the indices: (1, 0), (2, 1), (3, 2).
    /// At each cell, the difference between `j` and `i` is the same: -1.
    /// This offset identifies the potential run of matching tokens. To convert this to a 1-dimensional index in `runs`,
    /// we need to add the length of `A` to avoid a negative index.
    fn diagonal(&self, i: usize, j: usize) -> usize {
        j + self.a_ids.len() - i
    }

    fn find_longest_match(&mut self, a_range: Range<usize>, b_range: Range<usize>) -> Block {
        let mut best = Block {
            a: a_range.start,
            b: b_range.start,
            len: 0,
        };
        self.runs.fill(0);
        for i in a_range.clone() {
            // Does the token `A[i]` appear in `B`?
            let Some(js) = self.positions_in_b.get(self.a_ids[i]) else {
                continue;
            };
            // For each occurence of `A[i]` within `B[b_range]`:
            for &j in within(js, &b_range) {
                // Get the adjusted offset of `j - i` to index into `runs`.
                let d = self.diagonal(i, j);
                let run = if i > 0 && j > 0 && self.a_ids[i - 1] == self.b_ids[j - 1] {
                    // Continuing a matching subsequence
                    self.runs[d] + 1
                } else {
                    // Starting a matching subsequence
                    1
                };
                self.runs[d] = run;
                if run > best.len {
                    best = Block {
                        a: i + 1 - run,
                        b: j + 1 - run,
                        len: run,
                    };
                }
            }
        }
        best
    }

    fn get_matching_blocks(&mut self) -> Vec<Block> {
        let mut stack = vec![(0..self.a_ids.len(), 0..self.b_ids.len())];
        let mut blocks = Vec::new();
        while let Some((a_range, b_range)) = stack.pop() {
            let m = self.find_longest_match(a_range.clone(), b_range.clone());
            if m.len == 0 {
                continue;
            }
            // If there are tokens in both `A` and `B` before the longest match:
            if a_range.start < m.a && b_range.start < m.b {
                stack.push((a_range.start..m.a, b_range.start..m.b));
            }
            // If there are tokens in both `A` and `B` after the longest match:
            if m.a + m.len < a_range.end && m.b + m.len < b_range.end {
                stack.push((m.a + m.len..a_range.end, m.b + m.len..b_range.end));
            }
            blocks.push(m);
        }
        blocks.sort_unstable();
        // Make sure no blocks overlap.
        debug_assert!(
            blocks
                .windows(2)
                .all(|w| w[0].a + w[0].len < w[1].a || w[0].b + w[0].len < w[1].b)
        );
        blocks
    }
}

/// Return the subset of `js` with values inside the provided `range`.
/// `js` is a sorted list from `positions_in_b[token_id]`.
fn within<'a>(js: &'a [usize], range: &Range<usize>) -> &'a [usize] {
    let start = js.partition_point(|&j| j < range.start);
    let end = js.partition_point(|&j| j < range.end);
    &js[start..end]
}

fn get_opcodes(blocks: &[Block], len_a: usize, len_b: usize) -> Vec<Opcode> {
    let mut opcodes = Vec::with_capacity(2 * blocks.len() + 1);
    let (mut i, mut j) = (0, 0);
    for m in blocks {
        opcodes.extend(Opcode::for_gap(i..m.a, j..m.b));
        (i, j) = (m.a + m.len, m.b + m.len);
        opcodes.push(Opcode {
            tag: Tag::Equal,
            a: m.a..i,
            b: m.b..j,
        });
    }
    opcodes.extend(Opcode::for_gap(i..len_a, j..len_b));
    opcodes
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

        let total = a.len() + b.len();
        let matches: usize = blocks.iter().map(|m| m.len).sum();
        let ratio = if total == 0 {
            1.0
        } else {
            2.0 * matches as f64 / total as f64
        };
        Ok(Self {
            opcodes: get_opcodes(&blocks, a.len(), b.len()),
            ratio,
        })
    }

    fn get_opcodes<'py>(
        &self,
        py: Python<'py>,
    ) -> Vec<(Bound<'py, PyString>, usize, usize, usize, usize)> {
        self.opcodes
            .iter()
            .map(|op| (op.tag.name(py), op.a.start, op.a.end, op.b.start, op.b.end))
            .collect()
    }

    fn ratio(&self) -> f64 {
        self.ratio
    }
}
