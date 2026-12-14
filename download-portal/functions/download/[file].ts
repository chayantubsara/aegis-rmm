interface Env {
  RELEASES_BUCKET: R2Bucket;
}

const ALLOWED_FILES = new Set([
  "Aegis-RMM-Setup.exe",
  "Aegis-RMM-Setup.exe.sha256",
  "Aegis-RMM-Android.apk",
  "Aegis-RMM-Android.apk.sha256",
  "manifest.json",
]);

export const onRequestGet: PagesFunction<Env> = async (context) => {
  const fileParam = String(context.params.file ?? "");
  if (!ALLOWED_FILES.has(fileParam)) {
    return new Response(JSON.stringify({ error: "Release artifact not found" }), {
      status: 404,
      headers: { "Content-Type": "application/json" },
    });
  }

  const object = await context.env.RELEASES_BUCKET.get(fileParam);
  if (!object) {
    return new Response(
      JSON.stringify({
        error: "Artifact has not been uploaded to R2 yet",
        file: fileParam,
        hint: "Upload via: npx wrangler r2 object put aegis-rmm-releases/" + fileParam + " --file <path>",
      }),
      {
        status: 404,
        headers: { "Content-Type": "application/json" },
      }
    );
  }

  const headers = new Headers();
  object.writeHttpMetadata(headers);
  headers.set("ETag", object.httpEtag);
  headers.set("X-Content-Type-Options", "nosniff");
  headers.set("Cache-Control", "public, max-age=300");

  if (fileParam.endsWith(".exe") || fileParam.endsWith(".apk")) {
    headers.set("Content-Disposition", `attachment; filename="${fileParam}"`);
    headers.set(
      "Content-Type",
      fileParam.endsWith(".apk")
        ? "application/vnd.android.package-archive"
        : "application/vnd.microsoft.portable-executable"
    );
  } else if (fileParam.endsWith(".sha256")) {
    headers.set("Content-Type", "text/plain; charset=utf-8");
  } else {
    headers.set("Content-Type", "application/json; charset=utf-8");
  }

  return new Response(object.body, { headers });
};
