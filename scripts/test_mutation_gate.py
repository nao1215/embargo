"""Mutation infrastructure and package floors must fail closed."""
import contextlib
import io
import subprocess
import unittest
import json
from pathlib import Path
import tempfile
from unittest.mock import patch
import mutation_gate as gate


class MutationGateTests(unittest.TestCase):
    def test_project_publication_requires_one_complete_summary(self):
        log = 'EMBARGO_MUTATION_START\n'
        with self.assertRaises(ValueError):
            gate.measurement_from_log(log)
        summary = 'EMBARGO_MUTATION_SUMMARY '+json.dumps({'packages': {'a': {'counts': {'KILLED': 9, 'LIVED': 1, 'TIMED OUT': 1, 'NOT COVERED': 1}}, 'b': {'counts': {'KILLED': 10}}}})+'\n'
        measured = gate.measurement_from_log(log+summary)
        self.assertEqual(measured['mutation']['killed'], 19)
        self.assertEqual(measured['mutation']['timed_out'], 1)
        self.assertEqual(measured['efficacy'], 95)
        for text in (summary, log+summary+summary):
            with self.assertRaises(ValueError):
                gate.measurement_from_log(text)

    def test_source_fingerprints_tell_a_changed_source(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root/'internal').mkdir()
            (root/'a.go').write_text('package a\n', encoding='utf-8')
            (root/'internal'/'b.go').write_text('package b\n', encoding='utf-8')
            (root/'notes.txt').write_text('not Go\n', encoding='utf-8')
            before = gate.source_fingerprints(root)
            self.assertEqual(set(before), {'a.go', 'internal/b.go'})
            self.assertEqual(gate.source_fingerprints(root, {'a.go'}), {'a.go': before['a.go']})
            (root/'a.go').write_text('package a // changed\n', encoding='utf-8')
            self.assertNotEqual(gate.source_fingerprints(root, {'a.go'}), {'a.go': before['a.go']})

    def test_every_root_package_is_mutated(self):
        listed = subprocess.check_output(['go', 'list', '-buildvcs=false', '-f', '{{.Dir}}', './...'], cwd=gate.ROOT, text=True).split()
        listed = {Path(path).relative_to(gate.ROOT).as_posix() for path in listed} - {'.', 'cmd/embargo'}
        self.assertEqual(set(gate.PACKAGES), listed)

    def test_every_adapter_module_is_mutated(self):
        modules = {path.parent.relative_to(gate.ROOT).as_posix() for path in (gate.ROOT/'adapters').glob('*/go.mod')}
        self.assertEqual(set(gate.ADAPTERS), modules)
        self.assertTrue(modules)

    def test_gomagi_runs_the_selected_packages_with_its_own_memory_cap(self):
        command = gate.gomagi_command(4, gate.root_patterns({'.', 'internal/detect', gate.ADAPTERS[0]}), Path('out.json'), diff='origin/main', matrix=True)
        self.assertEqual(command, ['gomagi', 'run', '--workers', '4', '--output', 'out.json', '--diff', 'origin/main', '--matrix', '--', '.', './internal/detect'])
        self.assertNotIn('--memory-limit', command)
        self.assertEqual(gate.gomagi_command(2, ['./...'], Path('a.json'))[-2:], ['--', './...'])

    def test_timeout_is_not_a_kill(self):
        report = {'files': [{'file_name': 'embargotest/run.go', 'mutations': [{'status': value} for value in ['KILLED', 'LIVED', 'TIMED OUT', 'NOT COVERED', 'NOT VIABLE']]}]}
        got = gate.package_scores(report)['embargotest']
        self.assertEqual(got['score'], 66.67)
        self.assertEqual(got['coverage'], 75)
        self.assertEqual(gate.package_scores(report, 'adapters/zap')['adapters/zap/embargotest'], got)

    def test_gomagi_schema_v2_results_preserve_scores_and_survivor_locations(self):
        # gomagi v0.5.1 internal/report/report.go emits Stryker schema v2.
        report = {'schemaVersion': '2', 'files': {'hook.go': {
            'language': 'go', 'source': 'package hook\n'*5,
            'mutants': [
                {'id': str(index), 'mutatorName': 'CONDITIONALS_BOUNDARY',
                 'replacement': '<=', 'location': {'start': {'line': index, 'column': 7}, 'end': {'line': index, 'column': 8}},
                 'status': status, 'killedBy': ['TestHook'] if status == 'Killed' else []}
                for index, status in enumerate(('Killed', 'Survived', 'Timeout', 'NoCoverage', 'CompileError'), 1)
            ],
        }}}
        with tempfile.TemporaryDirectory() as directory:
            destination = Path(directory)/'report.json'
            destination.write_text(json.dumps(report), encoding='utf-8')
            with patch.object(gate.subprocess, 'run'):
                normalized = gate.run_gomagi(Path(directory), ['./...'], destination, 2, {}, matrix=True)
        expected = {'score': 66.67, 'coverage': 75.0, 'counts': {'KILLED': 1, 'LIVED': 1, 'TIMED OUT': 1, 'NOT COVERED': 1, 'NOT VIABLE': 1}}
        self.assertEqual(gate.package_scores(normalized), {'.': expected})
        files = [dict(file, file_name='adapters/grpc/'+file['file_name']) for file in normalized['files']]
        self.assertEqual(gate.package_scores({'files': files}), {'adapters/grpc': expected})
        self.assertEqual(gate.changed_survivors(files), [
            'adapters/grpc/hook.go:2:7 CONDITIONALS_BOUNDARY LIVED',
            'adapters/grpc/hook.go:3:7 CONDITIONALS_BOUNDARY TIMED OUT',
            'adapters/grpc/hook.go:4:7 CONDITIONALS_BOUNDARY NOT COVERED',
        ])
        with contextlib.redirect_stdout(io.StringIO()):
            gate.check({'.': expected}, {'.': {'score': 66.67, 'coverage': 75}})
            for floors in ({'score': 66.68, 'coverage': 75}, {'score': 66.67, 'coverage': 75.01}):
                with self.subTest(floors=floors), self.assertRaisesRegex(ValueError, 'mutation .* fell'):
                    gate.check({'.': expected}, {'.': floors})

    def test_gomagi_legacy_and_empty_reports_remain_readable(self):
        files = [{'file_name': 'a.go', 'mutations': [{'type': 'ARITHMETIC_BASE', 'line': 2, 'column': 7, 'status': 'KILLED'}]}]
        for report, expected in (({'files': files}, files), ({'files': []}, []), ({'files': None}, []), ({'schemaVersion': '2', 'files': {}}, [])):
            with self.subTest(report=report), tempfile.TemporaryDirectory() as directory:
                destination = Path(directory)/'report.json'
                destination.write_text(json.dumps(report), encoding='utf-8')
                with patch.object(gate.subprocess, 'run'):
                    normalized = gate.run_gomagi(Path(directory), ['./...'], destination, 2, {})
                self.assertEqual(normalized['files'], expected)
                if not expected:
                    with self.assertRaisesRegex(ValueError, 'empty mutation report'):
                        gate.package_scores(normalized)

    def test_gomagi_schema_v2_unknown_status_or_schema_cannot_pass(self):
        for version, status in (('2', 'Pending'), ('2', 'RuntimeError'), ('3', 'Killed')):
            report = {'schemaVersion': version, 'files': {'a.go': {'source': 'package a\n', 'mutants': [{
                'mutatorName': 'ARITHMETIC_BASE', 'status': status,
                'location': {'start': {'line': 2, 'column': 7}},
            }]}}}
            with self.subTest(version=version, status=status), tempfile.TemporaryDirectory() as directory:
                destination = Path(directory)/'report.json'
                destination.write_text(json.dumps(report), encoding='utf-8')
                with patch.object(gate.subprocess, 'run'), self.assertRaises(ValueError):
                    gate.run_gomagi(Path(directory), ['./...'], destination, 2, {})

    def test_gomagi_schema_v2_columns_remain_go_byte_columns(self):
        report = {'schemaVersion': '2', 'files': {'a.go': {
            'source': 'package a\nvar _ = "界😀" == ""\n',
            'mutants': [{'mutatorName': 'CONDITIONALS_NEGATION', 'status': 'Survived',
                         'location': {'start': {'line': 2, 'column': 15}}}],
        }}}
        self.assertEqual(gate.changed_survivors(gate.report_files(report)), ['a.go:2:19 CONDITIONALS_NEGATION LIVED'])

    def test_each_package_and_metric_must_remain_above_baseline(self):
        baseline = {'a': {'score': 90, 'coverage': 95}, 'b': {'score': 60, 'coverage': 80}}
        gate.check(baseline, baseline)
        for actual in ({'a': baseline['a']}, dict(baseline, a={'score': 89, 'coverage': 100}), dict(baseline, b={'score': 100, 'coverage': 79})):
            with self.assertRaises(ValueError):
                gate.check(actual, baseline)

    def test_every_failing_package_is_reported(self):
        baseline = {'a': {'score': 90, 'coverage': 95}, 'b': {'score': 60, 'coverage': 80}, 'c': {'score': 50, 'coverage': 50}}
        actual = dict(baseline, a={'score': 89, 'coverage': 95}, b={'score': 60, 'coverage': 79})
        with contextlib.redirect_stdout(io.StringIO()) as printed, self.assertRaises(ValueError) as failure:
            gate.check(actual, baseline)
        self.assertIn('a mutation score fell: 89 < 90', str(failure.exception))
        self.assertIn('b mutation coverage fell: 79 < 80', str(failure.exception))
        self.assertEqual(len(printed.getvalue().splitlines()), 3)

    def test_partial_runs_check_only_selected_packages(self):
        baseline = {'a': {'score': 90, 'coverage': 95}, 'b': {'score': 60, 'coverage': 80}}
        with contextlib.redirect_stdout(io.StringIO()):
            gate.check({'b': baseline['b']}, baseline, ['b'])
            for actual, selected in (({'b': baseline['b']}, ['a']), ({'z': baseline['b']}, ['z']), ({'b': {'score': 59, 'coverage': 80}}, ['b'])):
                with self.assertRaises(ValueError):
                    gate.check(actual, baseline, selected)

    def test_package_selection(self):
        self.assertIsNone(gate.selected_packages(None))
        self.assertEqual(gate.selected_packages('internal/detect, .,internal/detect'), ['.', 'internal/detect'])
        self.assertEqual(gate.selected_packages(gate.COMMAND), [gate.COMMAND])
        for value in ('', ',', 'internal', 'internal/detect,tests'):
            with self.assertRaises(ValueError):
                gate.selected_packages(value)

    def test_missing_or_unexecuted_results_cannot_pass(self):
        for report in ({'files': []}, {'files': [{'file_name': 'a.go', 'mutations': [{'status': 'NOT COVERED'}]}]}, {'files': [{'file_name': 'a.go', 'mutations': [{'status': 'RUNNING'}]}]}, {'files': [{'file_name': '../a.go', 'mutations': []}]}):
            with self.assertRaises(ValueError):
                gate.package_scores(report)

    def test_recorded_scores_cannot_diverge_from_expression_results(self):
        evidence = {'tool': gate.TOOL, 'files': [{'file_name': 'a.go', 'mutations': [{'type': 'CONDITIONALS_BOUNDARY', 'line': 2, 'column': 10, 'status': 'KILLED'}]}], 'source_sha256': {'a.go': 'a'*64}}
        baseline = {'tool': gate.TOOL, 'packages': gate.package_floors(gate.package_scores(evidence))}
        with tempfile.TemporaryDirectory() as directory:
            baseline_path, evidence_path = Path(directory)/'baseline.json', Path(directory)/'evidence.json'
            baseline_path.write_text(json.dumps(baseline), encoding='utf-8')
            evidence_path.write_text(json.dumps(evidence), encoding='utf-8')
            document_path = Path(directory)/'testing.md'
            document_path.write_text('<!-- mutation-baseline:start -->\n'+gate.mutation_table(baseline['packages'])+'<!-- mutation-baseline:end -->\n', encoding='utf-8')
            with patch.object(gate, 'BASELINE', baseline_path), patch.object(gate, 'EVIDENCE', evidence_path), patch.object(gate, 'DOCUMENT', document_path):
                gate.check_recorded_evidence()
                for name, floors in {'a floor above its measurement': {'score': 100.01}, 'a floor below its margin': {'score': 98.99}, 'a coverage floor below its margin': {'coverage': 99.49}}.items():
                    with self.subTest(name):
                        candidate = {'.': dict(baseline['packages']['.'], **floors)}
                        baseline_path.write_text(json.dumps({'tool': gate.TOOL, 'packages': candidate}), encoding='utf-8')
                        # The table matches the candidate, so only the floor interval can fail.
                        document_path.write_text('<!-- mutation-baseline:start -->\n'+gate.mutation_table(candidate)+'<!-- mutation-baseline:end -->\n', encoding='utf-8')
                        with self.assertRaisesRegex(ValueError, 'floor is not within'):
                            gate.check_recorded_evidence()
                baseline_path.write_text(json.dumps(baseline), encoding='utf-8')
                document_path.write_text('<!-- mutation-baseline:start -->\n'+gate.mutation_table(baseline['packages'])+'<!-- mutation-baseline:end -->\n', encoding='utf-8')
                gate.check_recorded_evidence()
                evidence['files'][0]['mutations'][0]['status'] = 'LIVED'
                evidence_path.write_text(json.dumps(evidence), encoding='utf-8')
                with self.assertRaisesRegex(ValueError, 'differs from its expression results'):
                    gate.check_recorded_evidence()

    def test_document_baseline_rejects_missing_and_stale_rows(self):
        packages = {'a': {'score': 79, 'coverage': 89.5, 'measured_score': 80, 'measured_coverage': 90, 'counts': {'KILLED': 4, 'LIVED': 1}}}
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory)/'testing.md'
            with patch.object(gate, 'DOCUMENT', path):
                for text in ('', '<!-- mutation-baseline:start -->\n<!-- mutation-baseline:end -->\n'):
                    path.write_text(text, encoding='utf-8')
                    with self.assertRaises(ValueError):
                        gate.document_baseline(packages)
                gate.document_baseline(packages, write=True)
                gate.document_baseline(packages)

    def test_floors_are_recorded_only_from_results_of_the_current_source(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)/'source'
            results = Path(directory)/'results'
            (root/'pkg').mkdir(parents=True)
            results.mkdir()
            (root/'root.go').write_text('package root\nfunc A(n int) bool { return n > 0 }\n')
            (root/'pkg/pkg.go').write_text('package pkg\nfunc B(n int) bool { return n == 0 }\n')
            files = [
                {'file_name': 'root.go', 'mutations': [{'type': 'CONDITIONALS_BOUNDARY', 'line': 2, 'column': 31, 'status': 'KILLED'}, {'type': 'CONDITIONALS_NEGATION', 'line': 2, 'column': 31, 'status': 'LIVED'}]},
                {'file_name': 'pkg/pkg.go', 'mutations': [{'type': 'CONDITIONALS_NEGATION', 'line': 2, 'column': 31, 'status': 'TIMED OUT'}]},
            ]
            digest = {name: gate.hashlib.sha256((root/name).read_bytes()).hexdigest() for name in ('root.go', 'pkg/pkg.go')}
            packages = {'.': {'score': 50.0, 'coverage': 100.0, 'counts': {'KILLED': 1, 'LIVED': 1}}, 'pkg': {'score': 100.0, 'coverage': 100.0, 'counts': {'TIMED OUT': 1}}}
            summary = {'tool': gate.TOOL, 'workers': 2, 'gomaxprocs': 2, 'packages': packages}

            def write(summary_packages=packages, fingerprints=digest, evidence=True, tool=gate.TOOL):
                (results/'summary.json').write_text(json.dumps(dict(summary, packages=summary_packages, tool=tool)))
                (results/'evidence.json').unlink(missing_ok=True)
                if evidence:
                    (results/'evidence.json').write_text(json.dumps({'tool': gate.TOOL, 'files': files, 'source_sha256': fingerprints}))

            with patch.object(gate, 'ROOT', root):
                write()
                result, evidence = gate.evidence_from(results)
                self.assertEqual(result, summary)
                self.assertEqual(evidence['source_sha256'], digest)
                cases = {
                    'a run without evidence is rejected': {'evidence': False},
                    'a run by another tool is rejected': {'tool': 'github.com/go-gremlins/gremlins/cmd/gremlins@v0.6.0'},
                    'a summary that disagrees with the expressions is rejected': {'summary_packages': dict(packages, pkg={'score': 0.0, 'coverage': 100.0, 'counts': {'LIVED': 1}})},
                    'a missing fingerprint is rejected': {'fingerprints': {'root.go': digest['root.go']}},
                    # The operator stays at the recorded column, so only the
                    # fingerprint shows the results describe other source.
                    'results measured on other source are rejected': {'fingerprints': dict(digest, **{'pkg/pkg.go': gate.hashlib.sha256(b'package pkg\nfunc B(n int) bool { return n == 1 }\n').hexdigest()})},
                }
                for name, arguments in cases.items():
                    with self.subTest(name):
                        write(**arguments)
                        with self.assertRaises(ValueError):
                            gate.evidence_from(results)

    def test_floors_sit_a_margin_under_the_measurement_and_only_move_up(self):
        measured = {
            'full': {'score': 100.0, 'coverage': 100.0, 'counts': {'KILLED': 5}},
            'partial': {'score': 96.54, 'coverage': 97.61, 'counts': {'KILLED': 9}},
            'empty': {'score': 0.4, 'coverage': 0.3, 'counts': {'LIVED': 1}},
        }
        floors = gate.package_floors(measured)
        self.assertEqual({name: (floor['score'], floor['coverage']) for name, floor in floors.items()}, {'full': (99.0, 99.5), 'partial': (95.54, 97.11), 'empty': (0.0, 0.0)})
        self.assertEqual(floors['partial']['measured_score'], 96.54)
        self.assertEqual(floors['partial']['counts'], {'KILLED': 9})
        # A floor recorded earlier above the new measurement minus its margin is kept.
        later = gate.package_floors(measured, {'partial': {'score': 96.0, 'coverage': 96.0}})
        self.assertEqual((later['partial']['score'], later['partial']['coverage']), (96.0, 97.11))
        gate.check_floors(later, measured)

    def test_recording_keeps_higher_floors_and_refuses_a_run_under_them(self):
        evidence = {'tool': gate.TOOL, 'files': [{'file_name': 'a.go', 'mutations': [{'type': 'CONDITIONALS_BOUNDARY', 'line': 2, 'column': 10, 'status': 'KILLED'}]}], 'source_sha256': {'a.go': 'a'*64}}
        result = {'tool': gate.TOOL, 'packages': gate.package_scores(evidence)}
        with tempfile.TemporaryDirectory() as directory:
            baseline_path, evidence_path, document_path = Path(directory)/'baseline.json', Path(directory)/'evidence.json', Path(directory)/'testing.md'
            document_path.write_text('<!-- mutation-baseline:start -->\n<!-- mutation-baseline:end -->\n', encoding='utf-8')
            with patch.object(gate, 'BASELINE', baseline_path), patch.object(gate, 'EVIDENCE', evidence_path), patch.object(gate, 'DOCUMENT', document_path):
                gate.record(result, evidence)
                self.assertEqual(json.loads(baseline_path.read_text())['packages']['.']['score'], 99.0)
                gate.check_recorded_evidence()
                baseline_path.write_text(json.dumps({'tool': gate.TOOL, 'packages': {'.': dict(json.loads(baseline_path.read_text())['packages']['.'], score=99.6)}}), encoding='utf-8')
                gate.record(result, evidence)
                self.assertEqual(json.loads(baseline_path.read_text())['packages']['.']['score'], 99.6)
                lower = {'tool': gate.TOOL, 'packages': {'.': {'score': 99.5, 'coverage': 100.0, 'counts': {'KILLED': 199, 'LIVED': 1}}}}
                with self.assertRaises(ValueError):
                    gate.record(lower, evidence)
                # Floors another tool recorded describe other mutants; a new
                # record replaces them instead of comparing with them.
                baseline_path.write_text(json.dumps({'tool': 'github.com/go-gremlins/gremlins/cmd/gremlins@v0.6.0', 'packages': {'.': {'score': 100.0, 'coverage': 100.0}}}), encoding='utf-8')
                gate.record(lower, evidence)
                self.assertEqual(json.loads(baseline_path.read_text())['packages']['.']['score'], 98.5)
                baseline_path.write_text(json.dumps({'tool': 'github.com/go-gremlins/gremlins/cmd/gremlins@v0.6.0', 'packages': json.loads(baseline_path.read_text())['packages']}), encoding='utf-8')
                with self.assertRaisesRegex(ValueError, 'another tool'):
                    gate.check_recorded_evidence()
