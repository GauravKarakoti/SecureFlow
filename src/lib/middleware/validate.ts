import { NextRequest, NextResponse } from "next/server";
import { z } from "zod";
import { scrubSensitiveData } from "@/lib/redaction";
import {
  resolveTrustedProxyOrigin,
  type ResolveTrustedProxyOriginInput,
  type TrustedProxyOriginResult,
} from "./proxy-clearance-guard";

export type ValidationLocation = "body" | "query" | "params";

export interface ValidationFieldError {
  location: ValidationLocation;
  field: string;
  message: string;
  code: string;
}

export interface ValidationErrorResponse {
  success: false;
  error: "BAD_REQUEST";
  message: string;
  details: ValidationFieldError[];
}

export interface RequestValidationSchemas<
  TBody = undefined,
  TQuery = undefined,
  TParams = undefined,
> {
  body?: z.ZodType<TBody>;
  query?: z.ZodType<TQuery>;
  params?: z.ZodType<TParams>;
  allowEmptyBody?: boolean;
}

export type ValidationResult<TBody, TQuery, TParams> =
  | {
      ok: true;
      data: {
        body: TBody;
        query: TQuery;
        params: TParams;
      };
    }
  | {
      ok: false;
      response: NextResponse<ValidationErrorResponse>;
    };

/**
 * Convert `URLSearchParams` to a flat record preserving repeated keys as string arrays.
 */
export function searchParamsToRecord(
  params: URLSearchParams,
): Record<string, string | string[]> {
  const record: Record<string, string | string[]> = {};
  for (const key of params.keys()) {
    if (Object.prototype.hasOwnProperty.call(record, key)) continue;
    const values = params.getAll(key);
    record[key] = values.length > 1 ? values : (values[0] ?? "");
  }
  return record;
}

/**
 * Normalize Zod issues into standardized, redacted field-level validation entries.
 */
export function formatZodIssues(
  location: ValidationLocation,
  issues: readonly z.ZodIssue[],
): ValidationFieldError[] {
  return issues.map((issue) => {
    const rawIssue = issue as z.ZodIssue & { keys?: string[] };
    if (issue.code === "unrecognized_keys" && Array.isArray(rawIssue.keys)) {
      const joinedKeys = rawIssue.keys.join(", ");
      const prefix = issue.path.length > 0 ? `${issue.path.join(".")}.` : "";
      return {
        location,
        field: `${prefix}${joinedKeys}` || "_root",
        message: scrubSensitiveData(
          `Unknown field(s) not allowed in ${location}: ${joinedKeys}`,
        ),
        code: "unrecognized_keys",
      };
    }

    const field = issue.path.length > 0 ? issue.path.join(".") : "_root";
    return {
      location,
      field,
      message: scrubSensitiveData(issue.message || "Invalid value"),
      code: issue.code,
    };
  });
}

/**
 * Build the standardized HTTP 400 validation error response.
 */
export function validationErrorResponse(
  details: ValidationFieldError[],
  message?: string,
  headers?: HeadersInit,
): NextResponse<ValidationErrorResponse> {
  const resolvedMessage =
    message ??
    (details.length > 0
      ? details.map((d) => d.message).join("; ")
      : "Request validation failed");
  return NextResponse.json<ValidationErrorResponse>(
    {
      success: false,
      error: "BAD_REQUEST",
      message: scrubSensitiveData(resolvedMessage),
      details,
    },
    { status: 400, headers },
  );
}

function resolveSearchParams(req: NextRequest | Request): URLSearchParams {
  const nextReq = req as NextRequest & { nextUrl?: URL };
  if (nextReq.nextUrl?.searchParams) {
    return nextReq.nextUrl.searchParams;
  }
  try {
    return new URL(req.url).searchParams;
  } catch {
    return new URLSearchParams();
  }
}

async function readJsonBody(
  req: NextRequest | Request,
  allowEmptyBody: boolean,
): Promise<{ ok: true; value: unknown } | { ok: false; error: ValidationFieldError }> {
  if (typeof req.text === "function") {
    try {
      const rawText = await req.text();
      if (!rawText || rawText.trim() === "") {
        if (allowEmptyBody) {
          return { ok: true, value: undefined };
        }
        return {
          ok: false,
          error: {
            location: "body",
            field: "_root",
            message: "Request body is required and must be valid JSON",
            code: "invalid_json",
          },
        };
      }
      return { ok: true, value: JSON.parse(rawText) };
    } catch {
      return {
        ok: false,
        error: {
          location: "body",
          field: "_root",
          message: "Malformed JSON request body",
          code: "invalid_json",
        },
      };
    }
  }

  try {
    const parsed = await req.json();
    return { ok: true, value: parsed };
  } catch {
    if (allowEmptyBody) {
      return { ok: true, value: undefined };
    }
    return {
      ok: false,
      error: {
        location: "body",
        field: "_root",
        message: "Malformed JSON request body",
        code: "invalid_json",
      },
    };
  }
}

/**
 * Validate `params`, `query`, and JSON `body` against shared Zod schemas,
 * returning parsed data or a standardized HTTP 400 error with field details (#2546).
 */
export async function validateRequest<
  TBody = undefined,
  TQuery = undefined,
  TParams = undefined,
>(
  req: NextRequest | Request,
  schemas: RequestValidationSchemas<TBody, TQuery, TParams>,
  context?: { params?: unknown | Promise<unknown> },
  responseHeaders?: HeadersInit,
): Promise<ValidationResult<TBody, TQuery, TParams>> {
  const details: ValidationFieldError[] = [];

  let parsedParams: TParams = undefined as TParams;
  if (schemas.params) {
    const rawParams = context?.params !== undefined ? await context.params : {};
    const res = schemas.params.safeParse(rawParams ?? {});
    if (!res.success) {
      details.push(...formatZodIssues("params", res.error.issues));
    } else {
      parsedParams = res.data;
    }
  }

  let parsedQuery: TQuery = undefined as TQuery;
  if (schemas.query) {
    const rawQuery = searchParamsToRecord(resolveSearchParams(req));
    const res = schemas.query.safeParse(rawQuery);
    if (!res.success) {
      details.push(...formatZodIssues("query", res.error.issues));
    } else {
      parsedQuery = res.data;
    }
  }

  let parsedBody: TBody = undefined as TBody;
  if (schemas.body) {
    const bodyRead = await readJsonBody(req, Boolean(schemas.allowEmptyBody));
    if (!bodyRead.ok) {
      details.push(bodyRead.error);
    } else if (bodyRead.value === undefined && schemas.allowEmptyBody) {
      const res = schemas.body.safeParse(undefined);
      if (!res.success) {
        details.push(...formatZodIssues("body", res.error.issues));
      } else {
        parsedBody = res.data;
      }
    } else {
      const res = schemas.body.safeParse(bodyRead.value);
      if (!res.success) {
        details.push(...formatZodIssues("body", res.error.issues));
      } else {
        parsedBody = res.data;
      }
    }
  }

  if (details.length > 0) {
    return {
      ok: false,
      response: validationErrorResponse(details, undefined, responseHeaders),
    };
  }

  return {
    ok: true,
    data: {
      body: parsedBody,
      query: parsedQuery,
      params: parsedParams,
    },
  };
}

/**
 * Legacy wrapper preserved for routes expecting `{ error: "Bad Request", message, details }`.
 */
export function withValidation<T>(
  schema: z.ZodType<T>,
  // eslint-disable-next-line @typescript-eslint/no-explicit-any
  handler: (req: NextRequest, payload: T, ...args: any[]) => Promise<NextResponse>,
) {
  // eslint-disable-next-line @typescript-eslint/no-explicit-any
  return async (req: NextRequest, ...args: any[]) => {
    try {
      // We must clone the request so we don't consume the body if the handler needs the raw buffer
      const clonedReq = req.clone();
      const body = await clonedReq.json();

      const result = schema.safeParse(body);

      if (!result.success) {
        return NextResponse.json(
          {
            error: "Bad Request",
            message: "Invalid request payload",
            details: result.error.issues,
          },
          { status: 400 },
        );
      }

      return handler(req, result.data, ...args);
    } catch {
      return NextResponse.json(
        { error: "Bad Request", message: "Malformed JSON payload" },
        { status: 400 },
      );
    }
  };
}

export function validateTrustedRequestOrigin(
  req: NextRequest | Request,
  options: Omit<ResolveTrustedProxyOriginInput, "headers"> & { statusCode?: 400 | 403 },
):
  | { ok: true; origin: string; host: string; protocol: "http" | "https"; resolution: TrustedProxyOriginResult }
  | { ok: false; response: NextResponse; resolution: TrustedProxyOriginResult } {
  const resolution = resolveTrustedProxyOrigin({
    headers: req.headers,
    allowedHosts: options.allowedHosts,
    trustProxyHops: options.trustProxyHops,
    defaultProtocol: options.defaultProtocol,
    rejectMultiValueForwardedHost: options.rejectMultiValueForwardedHost,
  });

  if (!resolution.trusted || !resolution.origin || !resolution.host || !resolution.protocol) {
    return {
      ok: false,
      resolution,
      response: NextResponse.json(
        {
          success: false,
          error: options.statusCode === 400 ? "BAD_REQUEST" : "FORBIDDEN",
          code: resolution.rejectionReason ?? "UNTRUSTED_HOST",
          message: scrubSensitiveData(
            resolution.reason ?? "Request origin could not be verified against trusted proxy policy",
          ),
        },
        { status: options.statusCode ?? 403 },
      ),
    };
  }

  return {
    ok: true,
    origin: resolution.origin,
    host: resolution.host,
    protocol: resolution.protocol,
    resolution,
  };
}
