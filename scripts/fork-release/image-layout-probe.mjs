// Actual Node subprocess adapter for test_hosted_image_binding.py.
import { hostedGitBuildContext, verifyImageLayout } from "./image.mjs";

const input = JSON.parse(process.argv[2]);
try {
  const result = await verifyImageLayout(input);
  console.log(
    JSON.stringify({
      ok: true,
      imageDigest: result.imageDigest,
      context: hostedGitBuildContext(input.manifest),
    }),
  );
} catch (error) {
  console.log(JSON.stringify({ ok: false, error: error.message }));
}
