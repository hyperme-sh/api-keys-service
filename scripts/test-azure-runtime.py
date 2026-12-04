# Exercise registry version creation without any registry or Azure access.

from pathlib import Path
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

    def test_production_candidate_protects_the_version_and_manifest(self):
        protection = PUBLISH.split('          az acr repository update', 1)[1]
        self.assertIn('--image "api-keys-service:$VERSION_TAG"', protection)
        self.assertIn('--image "api-keys-service@$DIGEST"', protection)
        self.assertEqual(protection.count('--write-enabled false --delete-enabled false'), 2)
        self.assertIn('for reference in "api-keys-service:$VERSION_TAG" "api-keys-service@$DIGEST"', protection)
        self.assertIn('.digest == $digest and .changeableAttributes.writeEnabled == false', protection)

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
                         mock + script + '\nensure_version "fixture.azurecr.io/test:v1.2.3"'],
                        env={'STATUS': status, 'DIGEST': 'sha256:' + 'a' * 64,
                             'DOCKER_CONFIG': temp, 'CALLS': str(calls), 'snapshot': temp},
                        capture_output=True, text=True, check=False,
                    )
                    self.assertEqual(result.returncode == 0, success, result.stderr)
                    self.assertEqual(calls.exists(), copy)


if __name__ == '__main__':
    unittest.main()
