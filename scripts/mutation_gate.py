"""Run gomagi on the root module and each adapter module and enforce per-package score floors."""
import argparse
from collections import Counter
import hashlib
import json
import os
import re
from pathlib import Path
import shutil
import subprocess

ROOT = Path(__file__).resolve().parents[1]
TOOL = 'github.com/nao1215/gomagi'
INSTALL = 'go install github.com/nao1215/gomagi/cmd/gomagi@latest'
BASELINE = ROOT/'doc/mutation-baseline.json'
EVIDENCE = ROOT/'doc/performance/mutation-baseline.json'
DOCUMENT = ROOT/'doc/testing.md'
COMMAND = 'cmd/embargo'
PACKAGES = ('embargotest', 'internal/ascii', 'internal/detect', 'internal/output', 'internal/saferecord')
# Each adapter is its own released module and gets its own floor.
ADAPTERS = tuple(sorted('adapters/'+path.parent.name for path in (ROOT/'adapters').glob('*/go.mod')))
STATUSES = {'KILLED', 'LIVED', 'NOT COVERED', 'NOT VIABLE', 'TIMED OUT'}
# A recorded floor sits this many points under the measured score and mutation
# coverage. A flaky test, or a test process ended by the kernel on a loaded
# host, moves a package by a mutant or two between otherwise identical runs; a
# floor equal to the measurement turned that into a failed weekly run. Floors
# still only move up: a later record keeps an earlier, higher floor.
SCORE_MARGIN = 1.0
COVERAGE_MARGIN = 0.5


def project_measurement(packages):
    counts = Counter()
    for package in packages.values():
        counts.update(package['counts'])
    killed, lived, timed_out = (counts[name] for name in ('KILLED', 'LIVED', 'TIMED OUT'))
    executed = killed+lived+timed_out
    return {'mutation': {'killed': killed, 'lived': lived, 'uncovered': counts['NOT COVERED'], 'timed_out': timed_out, 'not_viable': counts['NOT VIABLE'], 'skipped': 0}, 'efficacy': round(100*killed/(killed+lived), 2), 'mutator_coverage': round(100*executed/(executed+counts['NOT COVERED']), 2)}


def measurement_from_log(log):
    """Return the project measurement of a complete `make mutation` log."""
    summaries = re.findall(r'^EMBARGO_MUTATION_SUMMARY (.+)$', log, re.M)
    if 'EMBARGO_MUTATION_START' not in log or len(summaries) != 1:
        raise ValueError('project mutation run must be complete')
    return project_measurement(json.loads(summaries[0])['packages'])


def package_scores(report, prefix=''):
    packages = {}
    for file in report['files']:
        path = Path(file['file_name'])
        if path.is_absolute() or '..' in path.parts:
            raise ValueError('invalid mutation source path')
        package = (Path(prefix)/path).parent.as_posix() if prefix else path.parent.as_posix()
        counts = packages.setdefault(package, Counter())
        for mutant in file['mutations']:
            status = mutant['status'].replace('_', ' ').upper()
            if status not in STATUSES:
                raise ValueError('unknown or incomplete mutation result: '+status)
            counts[status] += 1
    result = {}
    for name, counts in sorted(packages.items()):
        denominator = counts['KILLED']+counts['LIVED']+counts['TIMED OUT']
        total = denominator+counts['NOT COVERED']
        if not denominator or not total:
            raise ValueError('no executed mutants for package '+name)
        result[name] = {'score': round(100*(counts['KILLED']+counts['TIMED OUT'])/denominator, 2), 'coverage': round(100*denominator/total, 2), 'counts': dict(sorted(counts.items()))}
    if not result:
        raise ValueError('empty mutation report')
    return result


def check(actual, baseline, selected=None):
    """Compare every measured package with its floors and report all of them
    before failing; selected limits the comparison to a partial run."""
    expected = set(baseline) if selected is None else set(selected)
    if set(actual) != expected or not expected <= set(baseline):
        raise ValueError('mutation package scope changed; review and measure every package')
    failures = []
    for name in sorted(expected):
        row = [name]
        for metric in ('score', 'coverage'):
            got, floor = actual[name][metric], baseline[name][metric]
            row.append(f'{metric} {got} (floor {floor})')
            if got < floor:
                failures.append(f'{name} mutation {metric} fell: {got} < {floor}')
        print('  '.join(row), flush=True)
    if failures:
        raise ValueError('; '.join(failures))


def known_packages():
    return ('.', *PACKAGES, COMMAND, *ADAPTERS)


def selected_packages(value):
    """Parse --packages: a comma-separated subset of the measured packages."""
    if value is None:
        return None
    names = [name.strip() for name in value.split(',') if name.strip()]
    unknown = sorted(set(names) - set(known_packages()))
    if not names or unknown:
        raise ValueError('--packages takes a comma-separated subset of: '+', '.join(known_packages()))
    return sorted(set(names))


def package_floors(measured, previous=None):
    """Return each package's floors: the measurement minus the margins, never
    below zero and never below a floor recorded earlier."""
    previous = previous or {}
    result = {}
    for name, package in sorted(measured.items()):
        score = round(max(0.0, package['score']-SCORE_MARGIN), 2)
        coverage = round(max(0.0, package['coverage']-COVERAGE_MARGIN), 2)
        if name in previous:
            score, coverage = max(score, previous[name]['score']), max(coverage, previous[name]['coverage'])
        result[name] = {'score': score, 'coverage': coverage, 'measured_score': package['score'], 'measured_coverage': package['coverage'], 'counts': package['counts']}
    return result


def check_floors(floors, measured):
    """Reject floors that do not belong to the measured expression results: a
    floor lies between the measurement minus its margin and the measurement."""
    if set(floors) != set(measured):
        raise ValueError('recorded mutation floors and expression results cover different packages')
    for name, package in measured.items():
        floor = floors[name]
        if (floor['counts'], floor['measured_score'], floor['measured_coverage']) != (package['counts'], package['score'], package['coverage']):
            raise ValueError('recorded mutation baseline differs from its expression results: '+name)
        for metric, margin in (('score', SCORE_MARGIN), ('coverage', COVERAGE_MARGIN)):
            if not round(max(0.0, package[metric]-margin), 2) <= floor[metric] <= package[metric]:
                raise ValueError(f'recorded {name} {metric} floor is not within {margin} of its measurement')


def mutation_table(packages):
    rows = ['| Package | Score floor | Measured score | Mutation coverage floor | Measured coverage | Killed | Lived | Timed out | Uncovered |', '|---|---:|---:|---:|---:|---:|---:|---:|---:|']
    for name, result in sorted(packages.items()):
        counts = result['counts']
        rows.append(f"| {name} | {result['score']:.2f}% | {result['measured_score']:.2f}% | {result['coverage']:.2f}% | {result['measured_coverage']:.2f}% | {counts.get('KILLED', 0)} | {counts.get('LIVED', 0)} | {counts.get('TIMED OUT', 0)} | {counts.get('NOT COVERED', 0)} |")
    return '\n'.join(rows)+'\n'


def document_baseline(packages, write=False):
    text = DOCUMENT.read_text(encoding='utf-8')
    pattern = r'(?s)(<!-- mutation-baseline:start -->\n).*?(<!-- mutation-baseline:end -->)'
    if text.count('<!-- mutation-baseline:start -->') != 1 or text.count('<!-- mutation-baseline:end -->') != 1 or len(re.findall(pattern, text)) != 1:
        raise ValueError('missing or duplicate mutation baseline markers')
    rendered = re.sub(pattern, lambda match: match[1]+mutation_table(packages)+match[2], text)
    if write:
        DOCUMENT.write_text(rendered, encoding='utf-8')
    elif text != rendered:
        raise ValueError('documented mutation baseline differs from recorded package floors')


def check_recorded_evidence():
    baseline = json.loads(BASELINE.read_text(encoding='utf-8'))
    evidence = json.loads(EVIDENCE.read_text(encoding='utf-8'))
    if evidence['tool'] != TOOL or baseline.get('tool') != TOOL:
        raise ValueError('recorded mutation evidence was made by another tool')
    check_floors(baseline['packages'], package_scores(evidence))
    files = {file['file_name'] for file in evidence['files']}
    if set(evidence['source_sha256']) != files:
        raise ValueError('recorded mutation evidence lacks source fingerprints')
    document_baseline(baseline['packages'])
    print('Recorded per-package mutation baseline agrees with all expression results.')


def gomagi_command(workers, patterns, destination, diff=None, matrix=False):
    """Return the gomagi command line for one module. gomagi exits 1 when a
    package's tests fail without any mutant, which fails the gate."""
    command = ['gomagi', 'run', '--workers', str(workers), '--output', str(destination)]
    if diff:
        command += ['--diff', diff]
    if matrix:
        command.append('--matrix')
    return command+['--', *patterns]


def source_fingerprints(root, names=None):
    """Return the SHA-256 of each Go source under root, or of the named ones,
    keyed by its path relative to root."""
    paths = [root/name for name in names] if names is not None else [path for path in root.rglob('*.go') if '.git' not in path.relative_to(root).parts]
    return {path.relative_to(root).as_posix(): hashlib.sha256(path.read_bytes()).hexdigest() for path in paths if path.is_file()}


def report_files(report):
    """Normalize gomagi's Stryker v2 report to the recorded evidence format.

    Older gomagi reports already use a list of files. Keep that format for
    scoring, adapter paths and --diff; the original JSON retains matrix data.
    """
    files = report['files']
    if files is None or isinstance(files, list):
        return files or []
    if not isinstance(files, dict) or report.get('schemaVersion') != '2':
        raise ValueError('unsupported gomagi mutation report schema')
    statuses = {'Killed': 'KILLED', 'Survived': 'LIVED', 'NoCoverage': 'NOT COVERED', 'Timeout': 'TIMED OUT', 'CompileError': 'NOT VIABLE'}
    normalized = []
    for name, file in files.items():
        mutations = []
        lines = file['source'].split('\n')
        for mutant in file['mutants']:
            status = mutant['status']
            if status not in statuses:
                raise ValueError('unknown or incomplete mutation result: '+status)
            start = mutant['location']['start']
            # Stryker columns count UTF-16 code units; Go diagnostics and our
            # legacy evidence use 1-based byte columns, including in --diff.
            prefix = lines[start['line']-1].encode('utf-16-le')[:2*(start['column']-1)]
            column = len(prefix.decode('utf-16-le').encode('utf-8'))+1
            mutations.append({'type': mutant['mutatorName'], 'line': start['line'], 'column': column, 'status': statuses[status]})
        normalized.append({'file_name': name, 'mutations': mutations})
    return normalized


def run_gomagi(module, patterns, destination, workers, env, diff=None, matrix=False):
    subprocess.run(gomagi_command(workers, patterns, destination, diff, matrix), cwd=module, env=env, check=True)
    if not destination.exists():
        return {'files': []}
    report = json.loads(destination.read_text(encoding='utf-8'))
    report['files'] = report_files(report)
    return report


def root_patterns(wanted):
    """Return the go package patterns of the selected root-module packages."""
    return ['./'+name if name != '.' else '.' for name in sorted(wanted - set(ADAPTERS))]


def changed_survivors(files):
    return [f"{file['file_name']}:{mutant['line']}:{mutant['column']} {mutant['type']} {mutant['status']}" for file in files for mutant in file['mutations'] if mutant['status'].replace('_', ' ').upper() in ('LIVED', 'TIMED OUT', 'NOT COVERED')]


def record(result, evidence):
    """Write the floors, expression evidence and documented table. A run under
    an existing floor is refused, and an existing floor is never lowered.
    Floors another tool recorded are replaced, not compared: its mutants differ."""
    previous = {}
    if BASELINE.exists():
        recorded = json.loads(BASELINE.read_text())
        if recorded.get('tool') == TOOL:
            # A package measured for the first time records its first floor.
            previous = recorded['packages']
            check({name: score for name, score in result['packages'].items() if name in previous}, previous)
    floors = package_floors(result['packages'], previous)
    BASELINE.write_text(json.dumps(dict(result, packages=floors), indent=2)+'\n')
    EVIDENCE.write_text(json.dumps(evidence, indent=2)+'\n')
    document_baseline(floors, write=True)


def evidence_from(directory):
    """Return the floors and evidence of a complete run from its
    mutation-results directory, such as the heavy workflow's artifact.

    Recording from the hosted runner's artifact makes the floor the gate's own
    measurement. The run stores the fingerprint of every source it mutated,
    and each must match the current checkout, so results measured on other
    source are rejected."""
    summary = json.loads((directory/'summary.json').read_text(encoding='utf-8'))
    if summary.get('tool') != TOOL:
        raise ValueError('mutation results were made by another tool')
    path = directory/'evidence.json'
    if not path.exists():
        raise ValueError('mutation results lack evidence.json; only a complete run writes it')
    evidence = json.loads(path.read_text(encoding='utf-8'))
    if evidence.get('tool') != TOOL or set(evidence.get('source_sha256', {})) != {file['file_name'] for file in evidence['files']}:
        raise ValueError('mutation evidence lacks source fingerprints')
    for name, digest in evidence['source_sha256'].items():
        source = ROOT/name
        if not source.is_file() or hashlib.sha256(source.read_bytes()).hexdigest() != digest:
            raise ValueError('mutation results were measured on other source: '+name)
    scores = package_scores(evidence)
    if scores != summary['packages']:
        raise ValueError('mutation results disagree with their summary')
    result = {'tool': TOOL, 'workers': summary['workers'], 'gomaxprocs': summary['gomaxprocs'], 'packages': scores}
    return result, evidence


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--workers', type=int, default=2)
    parser.add_argument('--test-cpu', type=int, default=2)
    parser.add_argument('--output', type=Path, default=ROOT/'mutation-results')
    parser.add_argument('--record', action='store_true')
    parser.add_argument('--check-evidence', action='store_true')
    parser.add_argument('--record-from', type=Path, metavar='DIR', help='record the floors of a complete run from its mutation-results directory, such as the heavy workflow artifact, instead of measuring')
    parser.add_argument('--diff', metavar='REF', help='mutate only lines changed since REF and list survivors; floors are not checked')
    parser.add_argument('--matrix', action='store_true', help='also report which tests kill which mutants (gomagi --matrix)')
    parser.add_argument('--packages', metavar='LIST', help='measure only these packages, such as internal/detect,., and check their floors; cannot record')
    args = parser.parse_args()
    try:
        selected = selected_packages(args.packages)
    except ValueError as error:
        parser.error(str(error))
    if selected is not None and args.record:
        parser.error('--record needs every package; omit --packages')
    wanted = set(selected or known_packages())
    if args.check_evidence:
        check_recorded_evidence()
        return
    if args.record_from:
        record(*evidence_from(args.record_from))
        print('Recorded mutation floors from '+str(args.record_from)+'.')
        return
    if not 1 <= args.workers <= 8 or not 1 <= args.test_cpu <= 2:
        parser.error('use at most eight mutation workers and two CPUs per test')
    if shutil.which('gomagi') is None:
        parser.error('gomagi is not on PATH; install it with: '+INSTALL)
    env = dict(os.environ, GOMAXPROCS=str(args.test_cpu), GOWORK='off', EMBARGO_MUTATION='1')
    args.output.mkdir(parents=True, exist_ok=True)
    output = args.output.resolve()
    print('EMBARGO_MUTATION_START', flush=True)
    listed = subprocess.check_output(['go', 'list', '-buildvcs=false', '-f', '{{.Dir}}', './...'], cwd=ROOT, env=env, text=True).split()
    listed = {Path(path).relative_to(ROOT).as_posix() for path in listed} - {'.', COMMAND}
    if listed != set(PACKAGES):
        raise ValueError('root packages changed; list every package in PACKAGES')
    # The fingerprints are taken before the runs, so the evidence describes
    # the bytes gomagi measured; a source that changes meanwhile fails the run.
    measured = source_fingerprints(ROOT)
    files = []
    patterns = root_patterns(wanted)
    if patterns:
        files += run_gomagi(ROOT, patterns, output/'root.json', args.workers, env, args.diff, args.matrix)['files']
    # An adapter module's go.mod replaces the root module with ../.., so it
    # builds against this checkout.
    for adapter in sorted(wanted & set(ADAPTERS)):
        report = run_gomagi(ROOT/adapter, ['./...'], output/(adapter.replace('/', '-')+'.json'), args.workers, env, args.diff, args.matrix)
        files += [dict(file, file_name=adapter+'/'+file['file_name']) for file in report['files']]
    if args.diff:
        survivors = changed_survivors(files)
        print('\n'.join(['Surviving mutants on changed lines:']+survivors) if survivors else 'Every mutant on changed lines was killed.')
        return
    scores = package_scores({'files': files})
    result = {'tool': TOOL, 'workers': args.workers, 'gomaxprocs': args.test_cpu, 'packages': scores}
    (output/'summary.json').write_text(json.dumps(result, indent=2)+'\n')
    if selected is not None:
        check(scores, json.loads(BASELINE.read_text())['packages'], selected)
        print('Mutation floors passed for '+', '.join(sorted(scores))+'.')
        return
    # The expression results with the fingerprints of the measured source let
    # --record-from take the floors from this run's artifact.
    names = {file['file_name'] for file in files}
    if names - set(measured) or source_fingerprints(ROOT, names) != {name: measured[name] for name in names}:
        raise ValueError('a measured source changed during the mutation run')
    evidence = {'tool': TOOL, 'files': files, 'source_sha256': {name: measured[name] for name in sorted(names)}}
    (output/'evidence.json').write_text(json.dumps(evidence, indent=2)+'\n')
    if args.record:
        record(result, evidence)
    else:
        check(scores, json.loads(BASELINE.read_text())['packages'])
    print('EMBARGO_MUTATION_SUMMARY '+json.dumps(result))
    print('Per-package mutation score and coverage floors passed; timed-out mutants count as detected.')


if __name__ == '__main__':
    main()
