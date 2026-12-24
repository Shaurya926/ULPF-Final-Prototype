"""Regression tests for the Minor Project hardening audit."""
import json
import shutil
import sqlite3
from pathlib import Path

import pytest
from fastapi.testclient import TestClient
from ulpf.api import create_app
from ulpf.registry import PluginRegistry, evaluate_detection_rules
from ulpf.errors import ContractError
from ulpf.storage import SQLiteStore

ROOT = Path(__file__).resolve().parents[1]
SAMPLE = 'timestamp=2026-08-26T17:00:00Z srcip=10.1.2.3 dstip=8.8.8.8 dstport=443 action=allow proto=tcp'
MAPPINGS = {'timestamp':'@timestamp','srcip':'source.ip','dstip':'destination.ip','dstport':'destination.port','action':'event.action','proto':'network.transport'}


@pytest.fixture
def audit_client(tmp_path):
    plugins = tmp_path / 'plugins'
    shutil.copytree(ROOT / 'plugins', plugins)
    return TestClient(create_app(str(tmp_path / 'audit.db'), str(plugins)), raise_server_exceptions=False)


def draft_body(payload=SAMPLE, **overrides):
    return dict(payload=payload, mappings=MAPPINGS, vendor='Synthetic', product='Device', plugin_id='new_device') | overrides


def register(client, body=None, **rules):
    draft = client.post('/api/v1/onboarding/drafts', json=body or draft_body()).json()
    return client.post(f"/api/v1/onboarding/drafts/{draft['draft_id']}/register", json=rules)


def test_preview_blank_does_not_crash(audit_client):
    response = audit_client.post('/api/v1/onboarding/preview', json=draft_body('   '))
    assert response.status_code == 400


@pytest.mark.parametrize('bad', ['srcip=10.1.2.3', 'dstport=443', 'timestamp=2026-08-26T17:00:00Z'])
def test_preview_validates_types(audit_client, bad):
    replacement = {'srcip=10.1.2.3':'srcip=999.1.2.3','dstport=443':'dstport=99999','timestamp=2026-08-26T17:00:00Z':'timestamp=not-a-date'}[bad]
    response = audit_client.post('/api/v1/onboarding/preview', json=draft_body(SAMPLE.replace(bad,replacement)))
    assert response.status_code == 200
    assert not response.json()['validation']['ready_for_plugin_review']


def test_no_unconditional_detection():
    assert evaluate_detection_rules({'rules':{}}, SAMPLE)['matched'] is False


def test_invalid_detection_rules_return_400(audit_client):
    draft = audit_client.post('/api/v1/onboarding/drafts', json=draft_body()).json()
    response = audit_client.post(f"/api/v1/onboarding/drafts/{draft['draft_id']}/test", json={'payload': SAMPLE, 'detection_rules':{'rules':{'all_regex':['[']}}})
    assert response.status_code == 400


def test_incomplete_draft_cannot_register(audit_client):
    response = register(audit_client, draft_body(mappings={'action':'event.action'}))
    assert response.status_code == 400
    assert len(audit_client.get('/api/v1/plugins').json()) == 5


def test_unmatched_fixture_cannot_register(audit_client):
    response = register(audit_client, detection_rules={'rules':{'all_contains':['not-present']}})
    assert response.status_code == 400
    assert len(audit_client.get('/api/v1/plugins').json()) == 5


def test_valid_registration_requires_timestamp_and_action(audit_client):
    response = register(audit_client)
    assert response.status_code == 200, response.text
    result = audit_client.post('/api/v1/ingest/paste', json={'payload':SAMPLE}).json()
    assert result['status'] == 'STORED'
    event = audit_client.get('/api/v1/events/' + result['event_id']).json()
    assert event['provenance']['mapping_version'] == '1.0.0'
    result = audit_client.post('/api/v1/ingest/paste', json={'payload':SAMPLE.replace('action=allow ', '')}).json()
    assert result['status'] == 'QUARANTINED'


def test_version_snapshot_metadata(audit_client):
    assert audit_client.post('/api/v1/plugins/fortigate/versions',json={'bump_type':'patch','release_notes':'First fix'}).status_code == 200
    import yaml
    registry = audit_client.app.state.registry
    snapshot = registry.root / 'fortigate' / 'versions' / '1.0.1' / 'manifest.yaml'
    assert yaml.safe_load(snapshot.read_text())['version'] == '1.0.1'
    details = audit_client.get('/api/v1/plugins/fortigate/versions/1.0.1').json()
    assert details['release_notes'] == 'First fix'


def test_old_event_search_is_not_silently_truncated(tmp_path):
    store = SQLiteStore(tmp_path/'data.db')
    # Insert synthetic minimal persisted records directly to exercise the query.
    with sqlite3.connect(store.path) as conn:
        for i in range(5001):
            raw = f'raw_{i}'
            timestamp = f'{i:05d}'
            conn.execute('INSERT INTO raw_events VALUES(?,?,?,?,?,?,?)', (raw,'a','hash',1,'STORED',timestamp,timestamp))
            event = {'event_id':f'evt_{i}', 'observer':{'vendor':'RareVendor' if i==0 else 'CommonVendor'}}
            conn.execute('INSERT INTO normalized_events VALUES(?,?,?,?,?,?,?)',(f'evt_{i}',raw,'test','{}','{}',json.dumps(event),timestamp))
    assert [x['event_id'] for x in store.query_events(vendor='RareVendor')] == ['evt_0']


def test_empty_file_is_not_stored(audit_client):
    assert audit_client.post('/api/v1/ingest/file?split_lines=false',content=b'').status_code == 400
    assert audit_client.app.state.store.count_raw_events() == 0


def test_raw_surrogate_rejected_without_500(audit_client):
    response = audit_client.post('/api/v1/ingest/paste', content=b'{"payload":"\\ud800"}', headers={'Content-Type':'application/json'})
    assert 400 <= response.status_code < 500
    assert audit_client.app.state.store.count_raw_events() == 0


def test_public_host_without_password_fails_closed(tmp_path, monkeypatch):
    monkeypatch.setenv('VERCEL','1')
    monkeypatch.delenv('ULPF_OPERATOR_PASSWORD',raising=False)
    client = TestClient(create_app(str(tmp_path/'hosted.db'),str(ROOT/'plugins')))
    assert client.get('/api/v1/events').status_code == 503


def test_configured_operator_auth(tmp_path, monkeypatch):
    monkeypatch.setenv('ULPF_OPERATOR_PASSWORD','test-only-password')
    client = TestClient(create_app(str(tmp_path/'hosted.db'),str(ROOT/'plugins')))
    assert client.get('/api/v1/events').status_code == 401
    assert client.get('/api/v1/events',auth=('operator','test-only-password')).status_code == 200


def test_integrity_actually_detects_inconsistent_raw_payload(audit_client):
    payload = (ROOT/'datasets/fortigate/allow.log').read_text().strip()
    result = audit_client.post('/api/v1/ingest/paste',json={'payload':payload}).json()
    path = f"/api/v1/events/{result['event_id']}/inspect"
    assert audit_client.get(path).json()['raw']['integrity_ok'] is True
    with sqlite3.connect(audit_client.app.state.store.path) as conn:
        conn.execute('UPDATE raw_events SET payload=? WHERE raw_event_id=?', ('changed fixture',result['raw_event_id']))
    assert audit_client.get(path).json()['raw']['integrity_ok'] is False


def test_invalid_confidence_cannot_register(audit_client):
    response = register(audit_client, detection_rules={'confidence':2, 'rules':{'all_contains':['timestamp=']}})
    assert response.status_code == 400


def test_cross_site_write_is_rejected(audit_client):
    response = audit_client.post('/api/v1/ingest/paste',json={'payload':SAMPLE},headers={'Sec-Fetch-Site':'cross-site'})
    assert response.status_code == 403
    assert audit_client.app.state.store.count_raw_events() == 0


def test_body_limit_applies_to_streamed_file(tmp_path, monkeypatch):
    monkeypatch.setenv('ULPF_MAX_FILE_BYTES','64')
    client = TestClient(create_app(str(tmp_path/'file.db'),str(ROOT/'plugins')))
    response = client.post('/api/v1/ingest/file',content=iter([b'X'*40,b'Y'*40]))
    assert response.status_code == 413
    assert client.app.state.store.count_raw_events() == 0
