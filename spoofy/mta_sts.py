# spoofy/mta_sts.py

import re

from .dmarc import parse_tags
from .resolver import get_resolver

_MTA_STS_VERSION = re.compile(r"^v\s*=\s*STSv1\s*(;|$)", re.IGNORECASE)
_TLS_RPT_VERSION = re.compile(r"^v\s*=\s*TLSRPTv1\s*(;|$)", re.IGNORECASE)


def _find(resolver, name, version):
    """Returns the first TXT record at `name` that starts with the given version tag."""
    for record in resolver.txt(name).records:
        if version.match(record.strip()):
            return record.strip()
    return None


class MTASTS:
    """The MTA-STS TXT record (RFC 8461 3.1) published at _mta-sts.<domain>.

    Only the DNS record is read. It shows that the domain asks senders to fetch
    an HTTPS policy; the policy itself is not downloaded.
    """

    def __init__(self, domain, resolver=None):
        resolver = resolver or get_resolver()
        self.record = _find(resolver, f"_mta-sts.{domain}", _MTA_STS_VERSION)
        self.id = parse_tags(self.record).get("id") if self.record else None


class TLSRPT:
    """The SMTP TLS reporting TXT record (RFC 8460 3) published at _smtp._tls.<domain>."""

    def __init__(self, domain, resolver=None):
        resolver = resolver or get_resolver()
        self.record = _find(resolver, f"_smtp._tls.{domain}", _TLS_RPT_VERSION)
        self.rua = parse_tags(self.record).get("rua") if self.record else None
