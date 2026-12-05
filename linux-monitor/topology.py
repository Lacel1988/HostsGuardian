"""Validate Engine-owned topology; no discovery, registration or topology inference here."""
import ipaddress
import json
from datetime import datetime, timezone


def validate(snapshot, now=None):
    if snapshot is None:
        return None
    now = now or datetime.now(timezone.utc)
    if not isinstance(snapshot, dict) or snapshot.get('schemaVersion') != 1:
        raise ValueError('Unsupported topology')
    stamp = datetime.fromisoformat(snapshot['snapshotUtc'].replace('Z', '+00:00'))
    if not -2 <= (now-stamp).total_seconds() <= 10:
        raise ValueError('Topology expired')
    nodes, links, networks = snapshot['nodes'], snapshot['links'], snapshot['networks']
    completeness = validate_completeness(snapshot.get('completeness'))
    if completeness and completeness['wholeGraphUnavailable']:
        raise ValueError('Unavailable graph cannot carry a topology')
    if not isinstance(nodes,list) or not isinstance(links,list) or not isinstance(networks,list) or len(nodes)>128 or len(links)>256 or len(networks)>64:
        raise ValueError('Unbounded topology')
    def text(value, limit=256):
        if not isinstance(value,str) or len(value)>limit or any(ord(c)<32 for c in value): raise ValueError('Invalid topology label')
    network_ids={n["id"] for n in networks if isinstance(n,dict) and isinstance(n.get("id"),str)}
    ids=set()
    for node in nodes:
        for field in ('id','kind','name','deviceType','presence','access','dnsActivity','coverage','binding','policyIdentity'):
            text(node[field])
        if not node['id'] or node['id'] in ids:raise ValueError('Duplicate node')
        ids.add(node['id'])
        if node.get('networkId') is not None and node['networkId'] not in network_ids:raise ValueError('Unknown network membership')
        if node['access'] not in ('Unknown','Ethernet','Wi-Fi') or node['coverage'] not in ('UNKNOWN','PARTIAL') or node['kind'] not in ('Engine','Registered','Provisional','Gateway','Infrastructure','Resolver'):
            raise ValueError('Unsupported topology semantics')
        if not isinstance(node['addresses'],list) or len(node['addresses'])>8 or not isinstance(node['macs'],list) or len(node['macs'])>8 or not isinstance(node['evidence'],list) or len(node['evidence'])>8:
            raise ValueError('Unbounded node evidence')
        for address in node['addresses']:text(address,64);ipaddress.ip_address(address)
        for mac in node['macs']:text(mac,32)
        if node['deviceId'] is not None:
            import uuid
            uuid.UUID(node['deviceId'])
        for evidence in node['evidence']:
            for field in ('provider','confidence','explanation'):text(evidence[field])
            if evidence['confidence'] not in ('UNKNOWN','OBSERVED','INFERRED','PROVEN','USER-CONFIRMED'):raise ValueError('Invalid evidence confidence')
    seen=set()
    for link in links:
        for field in ('id','from','to','relationship','confidence','explanation'):text(link[field])
        if link['id'] in seen or link['from'] not in ids or link['to'] not in ids or link['confidence'] not in ('UNKNOWN','OBSERVED','INFERRED','PROVEN'):
            raise ValueError('Invalid topology link')
        seen.add(link['id'])
    for network in networks:
        for field in ('id','name','membershipConfidence'):text(network[field])
    for field in ('omittedNodes','omittedLinks'):
        if type(snapshot[field]) is not int or snapshot[field]<0:raise ValueError('Invalid omitted count')
    return snapshot


def validate_completeness(value):
    if value is None:
        return None  # Legacy payload: metrics are unknown, not proved zero.
    if not isinstance(value, dict) or type(value.get('schemaVersion')) is not int or value['schemaVersion'] != 1:
        raise ValueError('Unsupported projection completeness')
    for field in ('inputTruncated', 'storeEvictions', 'omittedNodes', 'omittedLinks',
                  'omittedNetworks', 'evidenceOmitted', 'retainedHistory'):
        if type(value.get(field)) is not int or not 0 <= value[field] <= 9223372036854775807:
            raise ValueError('Invalid projection omission')
    if any(type(value.get(field)) is not bool for field in ('inputTruncationExact', 'wholeGraphUnavailable')):
        raise ValueError('Invalid projection availability')
    reason = value.get('reason')
    if not isinstance(reason, str) or len(reason) > 160 or any(ord(c) < 32 for c in reason):
        raise ValueError('Invalid projection reason')
    return value


def render_signature(value):
    """All drawing inputs, including network labels; observational timestamps alone are excluded."""
    value = value or {}
    return json.dumps(dict(nodes=[{k:v for k,v in n.items() if k != 'evidence'} for n in value.get('nodes', [])],
                           links=[{k:v for k,v in e.items() if k != 'observedAtUtc'} for e in value.get('links', [])],
                           networks=value.get('networks', [])), sort_keys=True, separators=(',', ':'))


def projection_note(value, completeness=None):
    completeness = validate_completeness(completeness if completeness is not None else (value or {}).get('completeness'))
    if value is None:
        reason = completeness['reason'] if completeness else 'missing, legacy or expired evidence'
        return 'Topology unavailable ('+reason+'); this is not an empty or complete network.'
    counts = {kind:sum(n['kind'] == kind for n in value['nodes']) for kind in ('Registered', 'Provisional')}
    note = f"Registered nodes {counts['Registered']} - provisional observations {counts['Provisional']} - omitted nodes {value['omittedNodes']} - omitted links {value['omittedLinks']}. "
    if completeness:
        note += (f"Input truncated {completeness['inputTruncated']}"+(' (lower bound)' if not completeness['inputTruncationExact'] else '')+
                 f" - store evictions {completeness['storeEvictions']} - omitted networks {completeness['omittedNetworks']}"
                 f" - evidence omitted {completeness['evidenceOmitted']} - retained history {completeness['retainedHistory']}. ")
    else:
        note += 'Legacy omission metrics unavailable; missing counters do not prove completeness. '
    return note+'Access technology and coverage remain evidence-limited.'


def positions(nodes):
    ordered=sorted(nodes,key=lambda n:({'Gateway':0,'Engine':1,'Infrastructure':2}.get(n['kind'],3),n.get('networkId') or '',n['id']))
    return {node['id']:(30+(i%4)*240,30+(i//4)*175) for i,node in enumerate(ordered)}
