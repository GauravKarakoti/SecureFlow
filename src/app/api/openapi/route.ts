import { readFile } from "node:fs/promises";
import path from "node:path";
import { NextRequest, NextResponse } from "next/server";
import { buildGeneratedOpenApiSpec } from "@/lib/validation/openapi-generator";

export const dynamic = "force-dynamic";

const SPEC_PATH = path.join(process.cwd(), "openapi.yaml");

/** Serves openapi.yaml (or generated OpenAPI 3.1 JSON when ?format=json) for /docs/api-playground. */
export async function GET(req?: NextRequest) {
  if (req?.nextUrl?.searchParams?.get("format") === "json") {
    return NextResponse.json(buildGeneratedOpenApiSpec(), {
      status: 200,
      headers: { "Cache-Control": "no-cache" },
    });
  }

  try {
    let spec = await readFile(SPEC_PATH, "utf8");
    // The spec is written in 3.0 syntax, so serve it as 3.0.3.
    spec = spec.replace(/^openapi:\s*3\.1\.\d+/m, "openapi: 3.0.3");

    return new NextResponse(spec, {
      status: 200,
      headers: {
        "Content-Type": "application/yaml; charset=utf-8",
        "Cache-Control": "no-cache",
      },
    });
  } catch {
    return NextResponse.json(
      { error: "The OpenAPI specification is unavailable." },
      { status: 500, headers: { "Cache-Control": "no-store" } },
    );
  }
}
