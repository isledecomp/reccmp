use std::ops::Range;

use rustc_hash::FxHashMap;

#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct Block {
    a: usize,
    b: usize,
    len: usize,
}

#[derive(Clone, Copy, Debug, PartialEq)]
pub enum Tag {
    Equal,
    Replace,
    Delete,
    Insert,
}

#[derive(Debug, PartialEq)]
pub struct Opcode {
    pub tag: Tag,
    pub a: Range<usize>,
    pub b: Range<usize>,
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

pub struct Matcher {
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
    pub fn new(a: &[&str], b: &[&str]) -> Self {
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

    pub fn get_matching_blocks(&mut self) -> Vec<Block> {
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

pub fn get_opcodes(blocks: &[Block], len_a: usize, len_b: usize) -> Vec<Opcode> {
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

pub fn get_ratio(blocks: &[Block], len_a: usize, len_b: usize) -> f64 {
    let total = len_a + len_b;
    if total == 0 {
        return 1.0;
    }
    let matches: usize = blocks.iter().map(|m| m.len).sum();
    2.0 * matches as f64 / total as f64
}

#[cfg(test)]
mod tests {
    use super::*;

    fn diff(a: &[&str], b: &[&str]) -> (Vec<Opcode>, f64) {
        let blocks = Matcher::new(a, b).get_matching_blocks();
        (
            get_opcodes(&blocks, a.len(), b.len()),
            get_ratio(&blocks, a.len(), b.len()),
        )
    }

    fn opcode(tag: Tag, a: Range<usize>, b: Range<usize>) -> Opcode {
        Opcode { tag, a, b }
    }

    #[test]
    fn one_insert_at_start() {
        let a = vec!["b"; 100];
        let b = [vec!["a"], vec!["b"; 100]].concat();
        let (opcodes, ratio) = diff(&a, &b);
        assert_eq!(
            opcodes,
            [
                opcode(Tag::Insert, 0..0, 0..1),
                opcode(Tag::Equal, 0..100, 1..101),
            ]
        );
        assert_eq!(ratio, 200.0 / 201.0);
    }

    #[test]
    fn one_insert_in_middle() {
        let a = vec!["b"; 100];
        let b = [vec!["b"; 50], vec!["a"], vec!["b"; 50]].concat();
        let (opcodes, ratio) = diff(&a, &b);
        assert_eq!(
            opcodes,
            [
                opcode(Tag::Equal, 0..50, 0..50),
                opcode(Tag::Insert, 50..50, 50..51),
                opcode(Tag::Equal, 50..100, 51..101),
            ]
        );
        assert_eq!(ratio, 200.0 / 201.0);
    }

    #[test]
    fn one_delete() {
        let a = [vec!["a"; 40], vec!["c"], vec!["b"; 40]].concat();
        let b = [vec!["a"; 40], vec!["b"; 40]].concat();
        let (opcodes, ratio) = diff(&a, &b);
        assert_eq!(
            opcodes,
            [
                opcode(Tag::Equal, 0..40, 0..40),
                opcode(Tag::Delete, 40..41, 40..40),
                opcode(Tag::Equal, 41..81, 40..80),
            ]
        );
        assert_eq!(ratio, 160.0 / 161.0);
    }

    #[test]
    fn find_longest_match_subranges() {
        let a = ["f", "o", "o", " ", "b", "a", "r"];
        let b = ["f", "o", "o", " ", "b", "a", "z", " ", "b", "a", "r"];
        let mut matcher = Matcher::new(&a, &b);

        let m = matcher.find_longest_match(0..7, 0..11);
        assert_eq!((m.a, m.b, m.len), (0, 0, 6));

        let m = matcher.find_longest_match(2..7, 4..11);
        assert_eq!((m.a, m.b, m.len), (3, 7, 4));

        let m = matcher.find_longest_match(0..7, 1..5);
        assert_eq!((m.a, m.b, m.len), (1, 1, 4));
    }

    #[test]
    fn ratio_for_null_seqn() {
        let (opcodes, ratio) = diff(&[], &[]);
        assert_eq!(opcodes, []);
        assert_eq!(ratio, 1.0);
    }
}
