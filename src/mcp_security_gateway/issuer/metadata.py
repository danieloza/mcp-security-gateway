"""Bind structured index results to a single task's existing catalog."""

from typing import Annotated, Literal

from pydantic import BaseModel, ConfigDict, Field, StringConstraints, TypeAdapter

from ..document_ids import DocumentCatalog
from ..schemas import DocumentAttributesIn

Key = Annotated[str, StringConstraints(pattern=r"^[a-z][a-z0-9_]{0,47}$")]
Value = Annotated[str, StringConstraints(min_length=1, max_length=160, pattern=r"^\S+(?: \S+)*$")]
Fields = Annotated[dict[Key, Value], Field(max_length=48)]
_requirements = TypeAdapter(Fields)


class IndexDocument(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)
    document_id: str = Field(pattern=r"^doc_[0-9a-f]{12}$")
    attributes: Fields = Field(min_length=1)


class MetadataSnapshot(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)
    schema_version: Literal["1"]
    documents: list[IndexDocument] = Field(min_length=1, max_length=256)

    def review(
        self, catalog: DocumentCatalog, required: dict[str, str], *, allow_missing: bool = False
    ) -> DocumentAttributesIn:
        """Only trusted host code supplies requirements and the missing-field policy."""
        snapshot = MetadataSnapshot.model_validate(self.model_dump())
        fields = {doc.document_id: doc.attributes for doc in snapshot.documents}
        if len(fields) != len(snapshot.documents):
            raise ValueError("Duplicate document ID in metadata")
        return catalog.verify_attributes(
            _requirements.validate_python(required, strict=True), fields, allow_missing=allow_missing
        )
