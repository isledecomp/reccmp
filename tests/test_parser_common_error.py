"""Tests for general error reporting or handling that don't fit into other files."""

from textwrap import dedent
import pytest
from reccmp.parser.error import AlertCode
from reccmp.parser.parser import DecompParser
from reccmp.parser.marker import MarkerType
from .parser_helpers import (
    AnnotationType,
    VALID_ANNOTATIONS,
    completion_token,
    sorted_alerts,
    symbol_tuples,
)


@pytest.fixture(name="parser")
def fixture_parser() -> DecompParser:
    return DecompParser()


def test_bracket_imbalance(parser: DecompParser):
    """Should report global bracket imbalance regardless of whether any markers were affected."""
    parser.read(dedent("""\
        }}
        // FUNCTION: TEST 0x1234
        void test() {{}}
    """))

    # Captured all markers.
    assert symbol_tuples(parser) == [(MarkerType.FUNCTION, "TEST", 0x1234)]

    # Error for bracket imbalance.
    assert sorted_alerts(parser) == [
        (AlertCode.CURLY_BRACKET_IMBALANCE, 1),
    ]


@pytest.mark.parametrize("marker_type, annotation_type", VALID_ANNOTATIONS)
def test_invalid_offset_marker(
    parser: DecompParser, marker_type: MarkerType, annotation_type: AnnotationType
):
    """Should detect but ignore a marker that fails to parse. GH #647"""
    parser.read(dedent(f"""\
        // {marker_type.name}: TEST 0xS3PlayCDA
        {completion_token(marker_type, annotation_type)}
        """))

    # Captured nothing.
    assert not symbol_tuples(parser)

    # Undecided whether we should alert here, so no assertions yet.
