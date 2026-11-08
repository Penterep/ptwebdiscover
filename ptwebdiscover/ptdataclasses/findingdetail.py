from dataclasses import dataclass
from requests.structures import CaseInsensitiveDict

@dataclass
class FindingDetail:
    url: str
    method: str | None
    data: str | None
    status_code: int | None
    content_type: str | None
    headers: CaseInsensitiveDict[str] | None