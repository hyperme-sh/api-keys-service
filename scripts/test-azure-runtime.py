# Exercise registry version creation without any registry or Azure access.

from pathlib import Path
import re
import subprocess
import tempfile
import textwrap
import unittest

ROOT = Path(__file__).resolve().parents[1]
WORKFLOW = (ROOT / '.github/workflows/publish-azure-runtime.yml').read_text()
PUBLISH = (ROOT / '.github/workflows/publish-azure-runtime-image.yml').read_text()


class AzureRuntimeContract(unittest.TestCase):
    def test_publication_and_signature_have_separate_permissions(self):
        trigger, jobs = WORKFLOW.split('\njobs:\n')
        admission, publish = jobs.split('\n  publish:\n')
        sign, verify = admission.split('\n  verify:\n')
        self.assertIn('  workflow_dispatch:', trigger)
        self.assertNotIn('pull_request', trigger)
        self.assertIn("github.ref == 'refs/heads/main'", sign)
        self.assertIn("github.ref == 'refs/heads/main'", publish)
        self.assertNotIn('azure/login', sign)
        self.assertNotIn('packages: write', sign)
        self.assertIn('attestations: write', sign)
        self.assertIn('uses: ./.github/workflows/publish-azure-runtime-image.yml', publish)
        self.assertIn('workflow_call:', PUBLISH)
        self.assertIn("github.event_name == 'workflow_dispatch'", PUBLISH)
        self.assertIn("github.ref == 'refs/heads/main'", PUBLISH)
        self.assertIn('github.workflow_ref == format(', PUBLISH)
        self.assertIn('environment: acr-runtime-release', PUBLISH)
        self.assertIn('gh attestation verify', verify)
        self.assertIn('attestations: read', verify)
        self.assertNotIn('packages: write', verify)
        self.assertNotIn('GH_TOKEN:', PUBLISH.split('    steps:', 1)[0])
        self.assertIn('needs: [sign, verify]', publish)
        self.assertIn('needs.sign.outputs.manifest', publish)

    def test_azure_credentials_are_confined_to_disposable_public_repository_workers(self):
        for workflow in (WORKFLOW, PUBLISH):
            self.assertNotIn('self-hosted', workflow)
            self.assertNotIn('debrunner', workflow)
        self.assertEqual(WORKFLOW.count('github.event.repository.private == false'), 3)
        self.assertEqual(WORKFLOW.count('runs-on: ubuntu-24.04'), 2)
        self.assertIn('github.event.repository.private == false', PUBLISH)
        self.assertIn('runs-on: ubuntu-24.04', PUBLISH)

    def test_production_candidate_verifies_the_version_and_manifest_digests(self):
        self.assertIn('for reference in "api-keys-service:$VERSION_TAG" "api-keys-service@$DIGEST"', PUBLISH)
        self.assertIn('.digest == $digest', PUBLISH)

    def test_version_copy_distinguishes_missing_drift_and_provider_failure(self):
        definitions = PUBLISH.split('          manifest_digest() {\n', 1)[1]
        definitions = definitions.split('          [[ "$(manifest_digest "$source")"', 1)[0]
        script = textwrap.dedent('          manifest_digest() {\n' + definitions)
        script = script.partition('input="$source"')[0]
        mock = r'''
docker() {
  case "$1 $2 $3" in
    'buildx imagetools inspect')
      [[ "$6" == '{{printf "%s" .Manifest.Digest}}' ]] || return 8
      case "$STATUS" in
        exact) printf '%s\n' "$DIGEST";;
        drift) printf 'sha256:%064d\n' 2;;
        missing) printf 'ERROR: %s: not found\n' "$4" >&2; return 1;;
        unauthorized) printf 'ERROR: authentication required\n' >&2; return 1;;
      esac ;;
    *) return 9;;
  esac
}

skopeo() {
  printf '%s\n' "$*" > "$CALLS"
}
'''
        with tempfile.TemporaryDirectory() as temp:
            for status, success, copy in (
                    ('exact', True, False), ('drift', False, False),
                    ('missing', True, True), ('unauthorized', False, False)):
                with self.subTest(status=status):
                    calls = Path(temp) / status
                    result = subprocess.run(
                        ['bash', '-euo', 'pipefail', '-c',
                         mock + script + '\nensure_ghcr_version "ghcr.io/fixture/test:v1.2.3"'],
                        env={'STATUS': status, 'DIGEST': 'sha256:' + 'a' * 64,
                             'DOCKER_CONFIG': temp, 'CALLS': str(calls), 'snapshot': temp},
                        capture_output=True, text=True, check=False,
                    )
                    self.assertEqual(result.returncode == 0, success, result.stderr)
                    self.assertEqual(calls.exists(), copy)

    def test_acr_copy_requires_confirmed_absence_and_preserves_existing_digest(self):
        function = re.search(
            r'^ {10}ensure_acr_version\(\) \{\n.*?^ {10}\}', PUBLISH, re.MULTILINE | re.DOTALL,
        )
        self.assertIsNotNone(function)
        mock = r'''
az() {
  case "$3" in
    show-tags) printf '%s\n' "$TAGS"; return "$LOOKUP_STATUS";;
    show) jq -n --arg digest "$FOUND_DIGEST" '{digest: $digest}';;
    *) return 99;;
  esac
}
skopeo() { printf 'copy %s\n' "${@: -1}"; }
'''
        digest = 'sha256:' + 'a' * 64
        target = 'acrfybercg47.azurecr.io/api-keys-service:v0.1.3'
        for tags, status, found, success, copy in (
            ('["v0.1.2","v0.1.30"]', 0, digest, True, True),
            ('["v0.1.3"]', 0, digest, True, False),
            ('["v0.1.3"]', 0, 'sha256:' + 'b' * 64, False, False),
            ('[]', 1, digest, False, False),
            ('null', 0, digest, False, False),
            ('["v0.1.3","v0.1.3"]', 0, digest, False, False),
            ('[]\n[]', 0, digest, False, False),
            ('', 0, digest, False, False),
        ):
            with self.subTest(tags=tags, status=status, found=found):
                result = subprocess.run(
                    ['bash', '-euo', 'pipefail', '-c',
                     mock + textwrap.dedent(function.group()) + '\nensure_acr_version'],
                    env={'TAGS': tags, 'LOOKUP_STATUS': str(status), 'FOUND_DIGEST': found,
                         'VERSION_TAG': 'v0.1.3', 'DIGEST': digest,
                         'registry': 'acrfybercg47', 'target': target,
                         'DOCKER_CONFIG': '/docker', 'snapshot': '/verified'},
                    capture_output=True, text=True, check=False,
                )
                self.assertEqual(result.returncode == 0, success, result.stderr)
                self.assertEqual(result.stdout, f'copy docker://{target}\n' if copy else '')


if __name__ == '__main__':
    unittest.main()
