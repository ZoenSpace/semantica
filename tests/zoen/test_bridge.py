import json
from datetime import datetime, timezone

from semantica.context.context_graph import ContextGraph
from semantica.zoen import ZoenBridge, canonical_sha256


BASE = "a" * 64


def _entities():
    return [
        {
            "id": "C-023",
            "type": "Customer",
            "name": "Metal Forte",
            "cnpj": "12.345.678/0001-90",
            "_zoen_source_ref": "erp:customers:C-023",
            "_zoen_source_kind": "erp",
        },
        {
            "id": "O-1001",
            "type": "Order",
            "orderNumber": "1001",
            "promisedDeliveryDate": "2026-08-20",
            "customer": "C-023",
            "_zoen_source_ref": "erp:orders:1001",
            "_zoen_source_kind": "erp",
        },
        {
            "id": "OP391",
            "type": "ProductionOrder",
            "order": "O-1001",
            "machine": "M-TORNO-02",
            "plannedFinish": "2026-08-18",
            "_zoen_source_ref": "production:OP391",
            "_zoen_source_kind": "erp",
        },
        {
            "id": "M-TORNO-02",
            "type": "Machine",
            "name": "Torno-02",
            "_zoen_source_ref": "production:machine:M-TORNO-02",
            "_zoen_source_kind": "erp",
        },
    ]


def test_real_semantica_discovery_emits_evidence_backed_zoen_proposal():
    bridge = ZoenBridge(generator_version="0.6.0", generator_commit="5048665d", min_occurrences=1)
    entities = _entities()
    relationships = [
        {
            "type": "orderCustomer",
            "source_type": "Order",
            "target_type": "Customer",
            "source": "O-1001",
            "target": "C-023",
        },
        {
            "type": "orderProductionOrder",
            "source_type": "Order",
            "target_type": "ProductionOrder",
            "source": "O-1001",
            "target": "OP391",
        },
    ]
    proposal = bridge.ontology_proposal(
        organization_id="enterprise-demo",
        base_revision=BASE,
        entities=entities,
        relationships=relationships,
        created_at=datetime(2026, 8, 9, 20, 0, tzinfo=timezone.utc),
    )

    assert proposal["contract"] == "OntologyProposal/v1"
    assert proposal["baseRevision"] == BASE
    names = {item["definition"]["header"]["displayName"] for item in proposal["proposedObjectTypes"]}
    assert names == {"Customer", "Order", "ProductionOrder", "Machine"}
    assert len(proposal["proposedLinkTypes"]) == 2
    assert proposal["sourceCoverage"]
    assert all(item["evidenceRefs"] for item in proposal["proposedObjectTypes"])
    assert all(item["evidenceRefs"] for item in proposal["proposedProperties"])
    assert all(item["evidenceRefs"] for item in proposal["proposedLinkTypes"])
    # Proposal identity is deterministic; observation time is audit metadata.
    again = bridge.ontology_proposal(
        organization_id="enterprise-demo",
        base_revision=BASE,
        entities=list(reversed(entities)),
        relationships=list(reversed(relationships)),
        created_at=datetime(2026, 8, 9, 21, 0, tzinfo=timezone.utc),
    )
    assert again["proposalId"] == proposal["proposalId"]


def _graph(order):
    facts = {
        "protheus:ORD-1001": ("delivery date 2026-08-20", "erp"),
        "whatsapp:MSG-77": ("delivery date 2026-08-25", "whatsapp"),
    }
    graph = ContextGraph(advanced_analytics=False, extract_entities=False, extract_relationships=False)
    for node_id in order:
        content, source_kind = facts[node_id]
        assert graph.add_node(node_id, "evidence", content, source_kind=source_kind)
    return graph


def test_context_result_is_canonical_across_graph_insertion_order():
    bridge = ZoenBridge()
    query = {
        "contract": "ContextQuery/v1",
        "organizationId": "enterprise-demo",
        "revisionDigest": BASE,
        "query": "delivery date",
        "limit": 10,
    }
    forward = bridge.context_result(query=query, graph=_graph(["protheus:ORD-1001", "whatsapp:MSG-77"]))
    reverse = bridge.context_result(query=query, graph=_graph(["whatsapp:MSG-77", "protheus:ORD-1001"]))
    assert forward == reverse
    assert forward["resultDigest"] == canonical_sha256({k: v for k, v in forward.items() if k != "resultDigest"})
    assert [item["nodeId"] for item in forward["evidence"]] == ["protheus:ORD-1001", "whatsapp:MSG-77"]
    assert all("score" not in item for item in forward["evidence"])


def test_bridge_canonical_json_matches_go_html_escaping_contract():
    raw = {"query": "delivery <ERP> & café\u2028next"}
    assert b"\\u003cERP\\u003e" in __import__("semantica.zoen.bridge", fromlist=["canonical_bytes"]).canonical_bytes(raw)
    assert b"\\u0026" in __import__("semantica.zoen.bridge", fromlist=["canonical_bytes"]).canonical_bytes(raw)
    assert b"caf\xc3\xa9\\u2028next" in __import__("semantica.zoen.bridge", fromlist=["canonical_bytes"]).canonical_bytes(raw)


def test_active_ontology_projection_is_grounded_but_not_promoted_to_authority():
    bridge = ZoenBridge()
    graph = ContextGraph(advanced_analytics=False, extract_entities=False, extract_relationships=False)
    projection = {
        "contract": "ActiveOntologyProjection/v1",
        "organizationId": "enterprise-demo",
        "revisionDigest": BASE,
        "compilerVersion": "ontology-compiler/v4",
        "projectionDigest": "b" * 64,
        "resources": [
            {
                "id": "01910000-0002-7000-8000-000000000001",
                "kind": "ObjectTypeDefinition",
                "namespace": "enterprise.demo",
                "apiName": "order",
                "displayName": "Order",
                "version": "v1.0.0",
                "status": "active",
                "origin": "deployment",
            }
        ],
    }
    assert bridge.ground_active_ontology(graph, projection) == 1
    exported = graph.to_dict()
    nodes = [node for node in exported["nodes"] if node["id"].startswith("zoen:ontology:")]
    assert len(nodes) == 1
    assert nodes[0]["properties"]["zoen_revision_digest"] == BASE
    assert nodes[0]["properties"]["source_kind"] == "zoen-active-ontology"
