"""The export document: every record, signed so that import takes only our own.

The signature is over the canonical form of the records, so a client may
reformat the JSON but not change what it says.
"""
import hashlib
import hmac
import json

from .errors import invalid
from .jsonutil import canonical
from .upgrade import upgrade

_FORMAT = "exposure/4"
_EARLIER_FORMATS = {"exposure/1": 1, "exposure/2": 2, "exposure/3": 3}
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


def import_document(document) -> list:
    """The records of a parsed document, as (kind, key, doc text) of this stage."""
    refusal = invalid("not a document this service exported")
    if not isinstance(document, dict) or set(document) != {"format", "signature", "records"}:
        raise refusal
    signature, records = document["signature"], document["records"]
    written_by = document["format"]
    if (not isinstance(written_by, str) or not isinstance(signature, str)
            or written_by not in (_FORMAT, *_EARLIER_FORMATS)):
        raise refusal
    if not hmac.compare_digest(signature.encode("utf-8"), _sign(canonical(records)).encode()):
        raise refusal
    if written_by != _FORMAT:
        records = upgrade(records, _EARLIER_FORMATS[written_by])
    return [(kind, key, canonical(doc)) for kind, key, doc in records]
