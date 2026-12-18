"""The export document: every record, signed so that import takes only our own.

The signature is over the canonical form of the records, so a client may
reformat the JSON but not change what it says.
"""
import hashlib
import hmac
import json

from .errors import invalid
from .jsonutil import canonical
from .state import package_id

_FORMAT = "exposure/3"
_STAGE_1_FORMAT = "exposure/1"
_STAGE_2_FORMAT = "exposure/2"
_KEY = b"exposure-state-transfer"


def _sign(records_text: str) -> str:
    return hmac.new(_KEY, records_text.encode("ascii"), hashlib.sha256).hexdigest()


def export_document(records) -> bytes:
    """Build the document from stored records without re-reading their JSON."""
    rows = ",".join(f"[{json.dumps(kind)},{json.dumps(key)},{doc}]"
                    for kind, key, doc in records)
    text = f"[{rows}]"
    return (f'{{"format":"{_FORMAT}","signature":"{_sign(text)}",'
            f'"records":{text}}}').encode("ascii")


def import_document(document):
    """The records of a parsed document, as (kind, key, doc text).

    Also says whether an earlier stage wrote it.
    """
    refusal = invalid("not a document this service exported")
    if not isinstance(document, dict) or set(document) != {"format", "signature", "records"}:
        raise refusal
    signature, records = document["signature"], document["records"]
    written_by = document["format"]
    if written_by not in (_FORMAT, _STAGE_2_FORMAT, _STAGE_1_FORMAT) or not isinstance(signature, str):
        raise refusal
    if not hmac.compare_digest(signature.encode("utf-8"), _sign(canonical(records)).encode()):
        raise refusal
    if written_by == _STAGE_1_FORMAT:
        records = [_from_stage_1(*record) for record in records]
    if written_by != _FORMAT:
        records = [_from_stage_2(*record) for record in records]
    return [(kind, key, canonical(doc)) for kind, key, doc in records], written_by != _FORMAT


def _from_stage_2(kind: str, key: str, doc):
    """A stage-2 record as this stage keeps it: releases require nothing."""
    if kind == "release":
        doc = {version: {**release, "requires": []} for version, release in doc.items()}
    return kind, key, doc


def _from_stage_1(kind: str, key: str, doc):
    """A stage-1 record as this stage keeps it: every package is in plain.

    Stored responses are left as they are, to be repeated exactly.
    """
    if kind == "release":
        versions = {version: {"day": day, "yanked": None} for version, day in doc.items()}
        return kind, package_id("plain", key), versions
    if kind == "advisory":
        return kind, key, {**doc, "ecosystem": "plain"}
    if kind == "deployment":
        packages = {package_id("plain", name): v for name, v in doc["packages"].items()}
        return kind, key, {**doc, "packages": packages, "freezes": []}
    return kind, key, doc
