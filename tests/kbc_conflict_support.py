"""Authored CVRF and CSAF documents that name the same products (same ``scope_id``). SYNTHETIC data; offline."""
from __future__ import annotations

import kbc_helpers as h
from kbc_k1_support import NOW, IntelligenceAdvisoryPort, import_doc, json_bytes, valid_csaf

from patchtrace.kbcorrelation import wiring
from patchtrace.kbcorrelation.context import build_bundle
from patchtrace.kbcorrelation.contracts import Lead
from patchtrace.kbcorrelation.index import ReverseIndex
from patchtrace.kbcorrelation.sources.importer import import_bytes
from patchtrace.kbcorrelation.store import WorkspaceStore

INV = '00000000-0000-4000-8000-000000000031'
#: The CVRF product tree without the family hints CSAF cannot carry, so both documents derive the same scopes.
PLAIN_PRODUCTS = tuple({'product_id': p['product_id'], 'name': p['name']} for p in h.PRODUCTS)
CWE_NAMES = {'CWE-79': "Improper Neutralization of Input During Web Page Generation ('Cross-site Scripting')",
             'CWE-89': "Improper Neutralization of Special Elements used in an SQL Command ('SQL Injection')",
             'CWE-125': 'Out-of-bounds Read'}


def cvrf(products=(h.PRODUCT_CLIENT,), *, cve=h.CVE_A, kb=h.KB_CLIENT, cwe='CWE-125', title='CVRF title',
         not_affected=(), supersedes=(), month='2099-Feb', released='2099-02-13', others=()):
    """One month: a Type 2 row for ``products`` (none when empty) and an optional negative status."""
    fix = {**h.remediation(2, kb, products), 'supersedes': list(supersedes)}
    row = h.vulnerability(cve, title, cwe=(cwe, CWE_NAMES[cwe]) if cwe else None, remediations=[fix] if products else [],
                          product_statuses={'Not affected': not_affected} if not_affected else None)
    value = h.cvrf_document([row, *others], release_id=month, products=PLAIN_PRODUCTS)
    if released is None:
        del value['document']['current_release_date']
    else:
        value['document']['current_release_date'] = released
    return value


def csaf(*, fixed=(), not_affected=(), affected=(), cve=h.CVE_A, kb=h.KB_CLIENT, cwe='CWE-125', title='CSAF title',
         tracking='PT-SYNTH-CONFLICT', version='1', released='2099-02-13T00:00:00Z'):
    """One advisory for one CVE: a vendor_fix naming ``kb`` for ``fixed``, and the listed product statuses."""
    value = valid_csaf()
    track = value['document']['tracking']
    track.update(id=tracking, version=version, current_release_date=released, initial_release_date=released,
                 revision_history=[{'number': str(n), 'date': released, 'summary': 'Authored revision'}
                                   for n in range(1, int(version) + 1)])
    vuln = value['vulnerabilities'][0]
    vuln.update(cve=cve, title=title, cwe={'id': cwe, 'name': CWE_NAMES[cwe]})
    vuln['product_status'] = {name: list(ids) for name, ids in (
        ('fixed', fixed), ('known_not_affected', not_affected), ('known_affected', affected)) if ids}
    vuln['remediations'] = [{'category': 'vendor_fix', 'details': f'Install update {kb}.', 'product_ids': list(fixed)}]
    if not fixed:
        del vuln['remediations']
    if not_affected:
        vuln['threats'] = [{'category': 'impact', 'details': 'Authored: the component is not present.',
                            'product_ids': list(not_affected)}]
    value['vulnerabilities'] = [vuln]
    return value


def doc(value):
    return import_bytes(json_bytes(value), now=NOW, advisory=IntelligenceAdvisoryPort()) if 'dialect' not in value \
        else import_doc(value)


def index_of(*docs):
    index = ReverseIndex()
    for item in docs:
        assert index.add(item)
    return index


def scope_id(document, product=h.PRODUCT_CLIENT):
    return next(s.scope_id for s in document.scopes if any(p.product_id == product for p in s.source_product_ids))


def bundle(index, *, lead=h.CVE_A, cves=(h.CVE_A,), scope=None, scope_id=None):
    coverage = index.coverage(scope, now=NOW)
    return build_bundle(investigation_id=INV, base_revision=1,
                        lead=Lead(kind='cve' if lead.startswith('CVE') else 'kb', value=lead, raw=lead), cves=cves,
                        index=index, rules=wiring.IntelligenceRules(), now=NOW, coverage=(coverage,),
                        scope_id=scope_id, pair_id=None, older_sha=None, newer_sha=None)


class Clock:
    def now_utc(self):
        return NOW


def service_of(tmp_path, *values):
    """A real service over a stored workspace holding ``values``; returns it with the imported documents."""
    service = wiring.build_service(tmp_path / 'workspace', clock=Clock())
    docs = []
    with WorkspaceStore(service.root, clock=Clock()) as store:
        for value in values:
            document = doc(value)
            assert store.add_document(document, json_bytes(value))
            docs.append(document)
    return service, docs
