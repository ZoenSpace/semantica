"""Versioned, non-authoritative Semantica -> Zoen contracts.

This module deliberately contains no Zoen storage or write API. It turns
Semantica discovery/retrieval results into evidence-bearing documents that the
Zoen authority kernel must independently validate and govern.
"""

from __future__ import annotations

import hashlib
import json
import re
import uuid
from copy import deepcopy
from datetime import datetime, timezone
from typing import Any, Dict, List, Mapping, Optional, Sequence

from semantica.context.context_graph import ContextGraph
from semantica.context.context_retriever import ContextRetriever
from semantica.ontology import OntologyGenerator

ONTOLOGY_PROPOSAL_V1 = "OntologyProposal/v1"
ACTIVE_ONTOLOGY_PROJECTION_V1 = "ActiveOntologyProjection/v1"
CONTEXT_QUERY_V1 = "ContextQuery/v1"
CONTEXT_RESULT_V1 = "ContextResult/v1"

# UUIDv5 is used only for stable *candidate* identities. Zoen still decides
# whether those candidates ever become governed ResourceIDs.
_CANDIDATE_NAMESPACE = uuid.UUID("01910000-0000-7000-8000-000000000001")
_PRIVATE_PREFIX = "_zoen_"


def canonical_bytes(value: Any) -> bytes:
    """Return bytes compatible with Go ``encoding/json`` canonical digests.

    Go's encoder escapes HTML-sensitive runes and U+2028/U+2029 even when the
    rest of Unicode remains UTF-8. The bridge mirrors that exact behavior so a
    query/evidence digest cannot differ merely because Python serialized it.
    Digest-bearing bridge payloads intentionally contain no floating values.
    """
    encoded = json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
    encoded = (
        encoded.replace("&", r"\u0026")
        .replace("<", r"\u003c")
        .replace(">", r"\u003e")
        .replace("\u2028", r"\u2028")
        .replace("\u2029", r"\u2029")
    )
    return encoded.encode("utf-8")


def canonical_sha256(value: Any) -> str:
    return hashlib.sha256(canonical_bytes(value)).hexdigest()


def _candidate_uuid(*parts: str) -> str:
    return str(uuid.uuid5(_CANDIDATE_NAMESPACE, "\x1f".join(parts)))


def _lower_camel(name: str) -> str:
    words = re.findall(r"[A-Z]+(?=[A-Z][a-z]|\d|\b)|[A-Z]?[a-z]+|\d+", name)
    if not words:
        return "entity"
    first = words[0].lower()
    return first + "".join(word if word.isupper() else word[:1].upper() + word[1:] for word in words[1:])


def _primitive_from_range(value: Optional[str]) -> str:
    return {
        "xsd:boolean": "boolean",
        "xsd:integer": "int64",
        "xsd:int": "int64",
        "xsd:long": "int64",
        "xsd:float": "float64",
        "xsd:double": "float64",
        "xsd:decimal": "decimal",
        "xsd:date": "date",
        "xsd:dateTime": "timestamp",
        "xsd:duration": "duration",
        "xsd:base64Binary": "bytes",
    }.get(value or "", "string")


def _record_evidence(entity: Mapping[str, Any], index: int) -> Dict[str, str]:
    source_ref = str(entity.get(f"{_PRIVATE_PREFIX}source_ref") or f"record:{index}")
    source_kind = str(entity.get(f"{_PRIVATE_PREFIX}source_kind") or "record")
    digest = entity.get(f"{_PRIVATE_PREFIX}content_digest")
    if not digest:
        visible = {k: v for k, v in entity.items() if not k.startswith(_PRIVATE_PREFIX)}
        digest = canonical_sha256(visible)
    evidence_id = str(entity.get(f"{_PRIVATE_PREFIX}evidence_id") or f"evidence:{digest[:24]}")
    excerpt = str(entity.get(f"{_PRIVATE_PREFIX}excerpt") or entity.get("text") or entity.get("name") or entity.get("id") or "")
    return {
        "id": evidence_id,
        "sourceRef": source_ref,
        "sourceKind": source_kind,
        "contentDigest": str(digest),
        "excerpt": excerpt,
    }


def _visible_entity(entity: Mapping[str, Any]) -> Dict[str, Any]:
    return {k: deepcopy(v) for k, v in entity.items() if not k.startswith(_PRIVATE_PREFIX)}


class ZoenBridge:
    """Produce Zoen bridge contracts using Semantica's real intelligence engine."""

    def __init__(
        self,
        *,
        generator_version: str = "0.6.0",
        generator_commit: str = "",
        min_occurrences: int = 1,
    ) -> None:
        self.generator_version = generator_version
        self.generator_commit = generator_commit
        self.ontology = OntologyGenerator(min_occurrences=min_occurrences)

    def ontology_proposal(
        self,
        *,
        organization_id: str,
        base_revision: str,
        entities: Sequence[Mapping[str, Any]],
        relationships: Sequence[Mapping[str, Any]] = (),
        namespace: str = "enterprise.demo",
        created_at: Optional[datetime] = None,
    ) -> Dict[str, Any]:
        """Infer ontology classes/properties and return ``OntologyProposal/v1``.

        Entity dictionaries may carry private ``_zoen_*`` provenance fields.
        They are removed before Semantica inference so provenance does not become
        a discovered business property.
        """
        if not organization_id:
            raise ValueError("organization_id is required")
        if not re.fullmatch(r"[0-9a-f]{64}", base_revision):
            raise ValueError("base_revision must be a lowercase sha256 digest")
        if not entities:
            raise ValueError("entities are required")

        visible_entities = [_visible_entity(entity) for entity in entities]
        classes = self.ontology.infer_classes({"entities": visible_entities}, build_hierarchy=False)
        # Keep the Zoen adapter resilient to upstream naming regressions: typed
        # source entities already carry the semantic class boundary, so the
        # bridge restores that original spelling before property inference.
        # The upstream naming fix remains a separate, independently reviewable
        # patch rather than a hidden requirement of the Zoen integration.
        classes_for_properties = deepcopy(classes)
        for class_def in classes_for_properties:
            inferred_from = str((class_def.get("metadata") or {}).get("inferred_from") or "")
            if inferred_from:
                class_def["name"] = inferred_from
        properties = self.ontology.infer_properties(
            {"entities": visible_entities, "relationships": [dict(item) for item in relationships]},
            classes_for_properties,
        )
        properties_by_domain: Dict[str, List[Mapping[str, Any]]] = {}
        for item in properties:
            for domain in item.get("domain") or []:
                properties_by_domain.setdefault(str(domain), []).append(item)

        evidence_by_id: Dict[str, Dict[str, str]] = {}
        evidence_by_type: Dict[str, List[str]] = {}
        coverage: Dict[tuple[str, str], Dict[str, str]] = {}
        for index, entity in enumerate(entities):
            evidence = _record_evidence(entity, index)
            evidence_by_id[evidence["id"]] = {
                "id": evidence["id"],
                "sourceRef": evidence["sourceRef"],
                "contentDigest": evidence["contentDigest"],
                **({"excerpt": evidence["excerpt"]} if evidence["excerpt"] else {}),
            }
            entity_type = str(entity.get("type") or entity.get("entity_type") or "Entity")
            evidence_by_type.setdefault(entity_type, []).append(evidence["id"])
            coverage[(evidence["sourceRef"], evidence["contentDigest"])] = {
                "sourceRef": evidence["sourceRef"],
                "sourceKind": evidence["sourceKind"],
                "contentDigest": evidence["contentDigest"],
            }

        proposed_objects: List[Dict[str, Any]] = []
        proposed_properties: List[Dict[str, Any]] = []
        object_candidate_by_semantica_name: Dict[str, Dict[str, str]] = {}
        for class_def in classes:
            inferred_from = str((class_def.get("metadata") or {}).get("inferred_from") or class_def["name"])
            class_name = inferred_from
            refs = sorted(set(evidence_by_type.get(inferred_from, [])))
            if not refs:
                continue
            api_name = _lower_camel(class_name)
            candidate_key = f"object:{api_name}"
            resource_id = _candidate_uuid(organization_id, namespace, "ObjectTypeDefinition", api_name)
            id_member = _candidate_uuid(resource_id, "property", "id")
            members: List[Dict[str, Any]] = [
                {
                    "id": id_member,
                    "apiName": "id",
                    "displayName": "ID",
                    "type": {"kind": "primitive", "primitive": "string"},
                    "cardinality": "required",
                    "immutable": True,
                }
            ]
            title_member = id_member
            inferred_names: set[str] = set()
            for prop in sorted(properties_by_domain.get(class_name, []), key=lambda item: str(item.get("name", ""))):
                # Semantica's PropertyGenerator returns relationship-derived
                # object properties and scalar data properties in one list.
                # Relationships become Zoen LinkType candidates below; copying
                # them into ObjectType scalar properties would duplicate the
                # semantic edge and collapse its range into a string.
                if prop.get("type") != "data":
                    continue
                raw_name = str(prop.get("name") or "")
                if not raw_name or raw_name == "id":
                    continue
                prop_name = _lower_camel(raw_name)
                if prop_name in inferred_names:
                    continue
                inferred_names.add(prop_name)
                member_id = _candidate_uuid(resource_id, "property", prop_name)
                members.append(
                    {
                        "id": member_id,
                        "apiName": prop_name,
                        "displayName": raw_name,
                        "type": {"kind": "primitive", "primitive": _primitive_from_range(prop.get("range"))},
                        "cardinality": "optional",
                    }
                )
                if prop_name in {"name", "title", "orderNumber"} and title_member == id_member:
                    title_member = member_id
                proposed_properties.append(
                    {
                        "candidateKey": f"property:{api_name}:{prop_name}",
                        "objectCandidateKey": candidate_key,
                        "apiName": prop_name,
                        "evidenceRefs": refs,
                        "confidence": 1.0,
                    }
                )
            definition = {
                "header": {
                    "id": resource_id,
                    "kind": "ObjectTypeDefinition",
                    "namespace": namespace,
                    "apiName": api_name,
                    "displayName": class_name,
                    "version": "v1.0.0",
                    "status": "experimental",
                    "owner": {"id": "team:ontology", "displayName": "Ontology"},
                    "origin": "deployment",
                },
                "properties": members,
                "primaryKey": id_member,
                "titleProperty": title_member,
            }
            proposed_objects.append(
                {
                    "candidateKey": candidate_key,
                    "definition": definition,
                    "evidenceRefs": refs,
                    "confidence": 1.0,
                }
            )
            object_candidate_by_semantica_name[class_name] = {
                "candidateKey": candidate_key,
                "resourceId": resource_id,
                "version": "v1.0.0",
            }
            object_candidate_by_semantica_name[inferred_from] = object_candidate_by_semantica_name[class_name]

        proposed_links: List[Dict[str, Any]] = []
        seen_link_candidates: set[str] = set()
        for relationship in relationships:
            rel_type = str(relationship.get("type") or relationship.get("relationship_type") or "relatedTo")
            source_type = str(relationship.get("source_type") or relationship.get("sourceType") or "")
            target_type = str(relationship.get("target_type") or relationship.get("targetType") or "")
            source_object = object_candidate_by_semantica_name.get(source_type)
            target_object = object_candidate_by_semantica_name.get(target_type)
            if source_object is None or target_object is None:
                continue
            evidence_ref = str(relationship.get("evidence_ref") or relationship.get("evidenceRef") or "")
            if not evidence_ref:
                source_id = str(relationship.get("source") or "")
                target_id = str(relationship.get("target") or "")
                source_ref_candidates = [
                    _record_evidence(entity, entity_index)["id"]
                    for entity_index, entity in enumerate(entities)
                    if str(entity.get("id") or "") in {source_id, target_id}
                ]
                evidence_refs = sorted(set(source_ref_candidates))
            else:
                evidence_refs = [evidence_ref]
            if not evidence_refs or any(ref not in evidence_by_id for ref in evidence_refs):
                continue
            api_name = _lower_camel(rel_type)
            candidate_key = f"link:{api_name}:{_lower_camel(source_type)}:{_lower_camel(target_type)}"
            if candidate_key in seen_link_candidates:
                continue
            seen_link_candidates.add(candidate_key)
            resource_id = _candidate_uuid(organization_id, namespace, "LinkTypeDefinition", api_name, source_type, target_type)
            definition = {
                "header": {
                    "id": resource_id,
                    "kind": "LinkTypeDefinition",
                    "namespace": namespace,
                    "apiName": api_name,
                    "displayName": rel_type,
                    "version": "v1.0.0",
                    "status": "experimental",
                    "owner": {"id": "team:ontology", "displayName": "Ontology"},
                    "origin": "deployment",
                },
                "sides": [
                    {
                        "id": _candidate_uuid(resource_id, "side", "source"),
                        "apiName": "source",
                        "displayName": source_type,
                        "target": {"id": source_object["resourceId"], "version": source_object["version"]},
                        "cardinality": "many",
                    },
                    {
                        "id": _candidate_uuid(resource_id, "side", "target"),
                        "apiName": "target",
                        "displayName": target_type,
                        "target": {"id": target_object["resourceId"], "version": target_object["version"]},
                        "cardinality": "many",
                    },
                ],
            }
            proposed_links.append(
                {
                    "candidateKey": candidate_key,
                    "definition": definition,
                    "evidenceRefs": evidence_refs,
                    "confidence": 1.0,
                }
            )

        proposed_objects.sort(key=lambda item: item["candidateKey"])
        proposed_properties.sort(key=lambda item: item["candidateKey"])
        proposed_links.sort(key=lambda item: item["candidateKey"])
        evidence = sorted(evidence_by_id.values(), key=lambda item: item["id"])
        source_coverage = sorted(coverage.values(), key=lambda item: (item["sourceRef"], item["contentDigest"]))
        fingerprint = {
            "baseRevision": base_revision,
            "organizationId": organization_id,
            "objects": proposed_objects,
            "properties": proposed_properties,
            "links": proposed_links,
            "sourceCoverage": source_coverage,
        }
        proposal_id = "semantica:" + canonical_sha256(fingerprint)[:32]
        created_at = created_at or datetime.now(timezone.utc)
        if created_at.tzinfo is None:
            created_at = created_at.replace(tzinfo=timezone.utc)

        return {
            "contract": ONTOLOGY_PROPOSAL_V1,
            "proposalId": proposal_id,
            "organizationId": organization_id,
            "baseRevision": base_revision,
            "proposedObjectTypes": proposed_objects,
            "proposedProperties": proposed_properties,
            "proposedLinkTypes": proposed_links,
            "proposedInterfaces": [],
            "evidence": evidence,
            "provenance": ["semantica:ontology/OntologyGenerator"],
            "sourceCoverage": source_coverage,
            "confidence": 1.0,
            "createdAt": created_at.astimezone(timezone.utc).isoformat().replace("+00:00", "Z"),
            "generator": {
                "name": "semantica",
                "version": self.generator_version,
                **({"commit": self.generator_commit} if self.generator_commit else {}),
            },
        }

    def ground_active_ontology(self, graph: ContextGraph, projection: Mapping[str, Any]) -> int:
        """Ground a governed Active Ontology projection into Semantica context."""
        if projection.get("contract") != ACTIVE_ONTOLOGY_PROJECTION_V1:
            raise ValueError("unsupported active ontology projection contract")
        revision = str(projection.get("revisionDigest") or "")
        if not re.fullmatch(r"[0-9a-f]{64}", revision):
            raise ValueError("active ontology projection revisionDigest is invalid")
        count = 0
        for resource in projection.get("resources") or []:
            node_id = f"zoen:ontology:{resource['id']}@{resource['version']}"
            content = f"{resource['kind']} {resource['namespace']}/{resource['apiName']}: {resource['displayName']}"
            if graph.add_node(
                node_id,
                "governed_ontology",
                content,
                source_kind="zoen-active-ontology",
                zoen_revision_digest=revision,
                zoen_resource_id=resource["id"],
                zoen_resource_kind=resource["kind"],
            ):
                count += 1
        return count

    def context_result(
        self,
        *,
        query: Mapping[str, Any],
        graph: ContextGraph,
    ) -> Dict[str, Any]:
        """Retrieve Semantica context and emit a canonical ``ContextResult/v1``."""
        if query.get("contract") != CONTEXT_QUERY_V1:
            raise ValueError("unsupported context query contract")
        organization_id = str(query.get("organizationId") or "")
        revision = str(query.get("revisionDigest") or "")
        text = str(query.get("query") or "").strip()
        limit = int(query.get("limit") or 0)
        if not organization_id or not re.fullmatch(r"[0-9a-f]{64}", revision) or not text or limit <= 0:
            raise ValueError("invalid context query")

        query_digest = canonical_sha256(
            {
                "contract": CONTEXT_QUERY_V1,
                "limit": limit,
                "organizationId": organization_id,
                "query": text,
                "revisionDigest": revision,
            }
        )
        retriever = ContextRetriever(
            knowledge_graph=graph,
            vector_store=None,
            memory_store=None,
            use_graph_expansion=True,
            max_expansion_hops=0,
            hybrid_alpha=1.0,
        )
        # `_retrieve_from_graph` is used deliberately here: the public hybrid
        # path may rerank on scores, while the governed handoff only needs the
        # evidence rows. Scores are thrown away before canonicalization.
        rows = retriever._retrieve_from_graph(text, limit, max_hops=0)
        evidence: List[Dict[str, str]] = []
        seen: set[tuple[str, str]] = set()
        for row in rows:
            node_id = str(row.metadata.get("node_id") or "")
            node_type = str(row.metadata.get("node_type") or "")
            source_ref = str(row.source or "")
            source_kind = str(row.metadata.get("source_kind") or row.metadata.get("sourceKind") or "graph")
            key = (node_id, source_ref)
            if not node_id or not node_type or not source_ref or not row.content or key in seen:
                continue
            seen.add(key)
            evidence.append(
                {
                    "sourceRef": source_ref,
                    "sourceKind": source_kind,
                    "nodeId": node_id,
                    "nodeType": node_type,
                    "content": str(row.content),
                }
            )
        evidence.sort(key=lambda item: (item["nodeId"], item["sourceRef"], item["content"]))
        evidence = evidence[:limit]
        result_core = {
            "contract": CONTEXT_RESULT_V1,
            "organizationId": organization_id,
            "revisionDigest": revision,
            "queryDigest": query_digest,
            "evidence": evidence,
        }
        return {**result_core, "resultDigest": canonical_sha256(result_core)}
