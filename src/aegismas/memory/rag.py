"""Tenant-isolated RAG / Memory store with provenance and injection quarantine."""

from __future__ import annotations

import secrets
import threading
from dataclasses import dataclass, field

from aegismas.gateway.dlp import scan_and_redact
from aegismas.models import TrustLevel


@dataclass
class MemoryDocument:
    doc_id: str
    tenant_id: str
    title: str
    content: str
    source: str
    trust_level: TrustLevel = TrustLevel.UNTRUSTED
    quarantined: bool = False
    flags: list[str] = field(default_factory=list)


class TenantIsolatedRAG:
    """In-memory / RLS-enforced document store with untrusted-source quarantine."""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._docs: list[MemoryDocument] = []

    def ingest(
        self,
        *,
        tenant_id: str,
        title: str,
        content: str,
        source: str,
        trust_level: TrustLevel = TrustLevel.UNTRUSTED,
    ) -> MemoryDocument:
        """Ingest a document with DLP redaction and prompt-injection quarantine."""
        scan = scan_and_redact(content, redact_pii=True, redact_secrets=True)
        quarantined = scan.is_suspicious
        doc = MemoryDocument(
            doc_id=f"doc_{secrets.token_hex(6)}",
            tenant_id=tenant_id,
            title=title,
            content=scan.sanitized_text,
            source=source,
            trust_level=trust_level,
            quarantined=quarantined,
            flags=[f.value for f in scan.flags],
        )
        with self._lock:
            self._docs.append(doc)
        return doc

    def search(
        self,
        *,
        tenant_id: str,
        query: str,
        include_untrusted: bool = False,
        limit: int = 5,
    ) -> list[MemoryDocument]:
        """Search documents strictly scoped to `tenant_id` (RLS), excluding quarantined docs."""
        q_terms = [t.lower() for t in query.split() if len(t) > 1]
        with self._lock:
            candidates = [
                d
                for d in self._docs
                if d.tenant_id == tenant_id
                and not d.quarantined
                and (include_untrusted or d.trust_level == TrustLevel.VERIFIED)
            ]

        scored: list[tuple[int, MemoryDocument]] = []
        for doc in candidates:
            haystack = f"{doc.title} {doc.content}".lower()
            score = sum(1 for term in q_terms if term in haystack)
            if score > 0 or not q_terms:
                scored.append((score, doc))

        scored.sort(key=lambda item: item[0], reverse=True)
        return [doc for _, doc in scored[:limit]]
