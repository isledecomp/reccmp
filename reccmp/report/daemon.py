from datetime import datetime
from dataclasses import dataclass
from typing import Literal
from pydantic import BaseModel, ValidationError
from reccmp.types import EntityType
from .diff import RawDiffOutput
from .internal import (
    ReccmpReportDeserializeError,
    ReccmpReportEntity,
    ReccmpStatusReport,
)


@dataclass
class JSONDaemonEntity:
    # pylint:disable=too-many-instance-attributes
    address: int
    name: str
    matching: float
    type: EntityType
    # Optional fields
    recomp: int | None = None
    stub: bool = False
    library: bool = False
    effective: bool = False
    rdiff: RawDiffOutput | None = None


class JSONDaemonReport(BaseModel):
    file: str
    format: Literal["daemon"]
    timestamp: float
    data: list[JSONDaemonEntity]
    function_count: int | None = None


def serialize_daemon_report(
    report: ReccmpStatusReport,
    diff_included: bool = False,
) -> str:
    entities = []

    for addr, e in report.entities.items():
        if not e.is_matched():
            continue

        # The dict key and the entity's `orig_addr` property should never differ.
        assert addr == e.orig_addr

        report_ent = JSONDaemonEntity(
            address=addr,
            name=e.name,
            matching=e.accuracy,
            recomp=e.recomp_addr,
            stub=e.is_stub,
            library=e.is_library,
            effective=e.is_effective_match,
            rdiff=e.rdiff if diff_included else None,
            type=e.type,
        )

        entities.append(report_ent)

    # Recalculate before freezing the value.
    report.update_function_count()

    obj = JSONDaemonReport(
        file=report.filename,
        format="daemon",
        timestamp=report.timestamp.timestamp(),
        data=entities,
        function_count=report.function_count,
    )
    return obj.model_dump_json(exclude_defaults=True)


def deserialize_daemon_report(json_str: str | bytes) -> ReccmpStatusReport:
    try:
        obj = JSONDaemonReport.model_validate_json(json_str)
    except ValidationError as ex:
        raise ReccmpReportDeserializeError from ex

    report = ReccmpStatusReport(
        filename=obj.file,
        timestamp=datetime.fromtimestamp(obj.timestamp),
    )
    report.function_count = obj.function_count or 0

    for e in obj.data:
        report.entities[e.address] = ReccmpReportEntity(
            orig_addr=e.address,
            name=e.name,
            accuracy=e.matching,
            type=e.type,
            recomp_addr=e.recomp,
            is_stub=e.stub,
            is_library=e.library,
            is_effective_match=e.effective,
            rdiff=e.rdiff,
        )

    report.update_function_count()
    return report
