// Mistral OCR request, raster, and retry contracts exercised through the provider boundary.
import { withFetchPreconnect } from "openclaw/plugin-sdk/test-env";
import {
  createRequestCaptureJsonFetch,
  installPinnedHostnameTestHooks,
} from "openclaw/plugin-sdk/test-media-understanding";
import { describe, expect, it, vi } from "vitest";
import { mistralMediaUnderstandingProvider } from "./media-understanding-provider.js";
import {
  abortReasonError,
  extractOcr,
  JPEG_BASE64,
  OCR_MODEL,
  OCR_PAGE,
  OCR_RESPONSE,
  PNG_BASE64,
  requestBodyText,
  WEBP_BASE64,
  withFrozenClock,
} from "./mistral-ocr.test-support.js";

installPinnedHostnameTestHooks();

describe("mistralMediaUnderstandingProvider", () => {
  it("rejects invalid one-based page numbers before issuing OCR", async () => {
    const fetchFn = withFetchPreconnect(vi.fn());

    await expect(
      mistralMediaUnderstandingProvider.extractDocumentText!({
        buffer: Buffer.from("pdf"),
        fileName: "doc.pdf",
        mime: "application/pdf",
        apiKey: "test-mistral-key",
        pageNumbers: [0],
        timeoutMs: 5000,
        fetchFn,
      }),
    ).rejects.toThrow("Invalid Mistral OCR page number: 0");
    expect(fetchFn).not.toHaveBeenCalled();
  });

  it("rejects duplicate page numbers before issuing OCR", async () => {
    const fetchFn = withFetchPreconnect(vi.fn());

    await expect(
      mistralMediaUnderstandingProvider.extractDocumentText!({
        buffer: Buffer.from("pdf"),
        fileName: "doc.pdf",
        mime: "application/pdf",
        apiKey: "test-mistral-key",
        pageNumbers: [1, 1],
        timeoutMs: 5000,
        fetchFn,
      }),
    ).rejects.toThrow("page selection contains duplicate pages");
    expect(fetchFn).not.toHaveBeenCalled();
  });

  it("honors cancellation before encoding or issuing OCR", async () => {
    const controller = new AbortController();
    controller.abort();
    const fetchFn = withFetchPreconnect(vi.fn());

    await expect(
      mistralMediaUnderstandingProvider.extractDocumentText!({
        buffer: Buffer.from("pdf"),
        fileName: "doc.pdf",
        mime: "application/pdf",
        pageNumbers: [1],
        apiKey: "test-mistral-key",
        timeoutMs: 5000,
        signal: controller.signal,
        fetchFn,
      }),
    ).rejects.toBeDefined();
    expect(fetchFn).not.toHaveBeenCalled();
  });

  it("honors cancellation while the OCR request is in flight", async () => {
    const controller = new AbortController();
    let markStarted!: () => void;
    const started = new Promise<void>((resolve) => {
      markStarted = resolve;
    });
    const fetchFn = withFetchPreconnect(async (_input: RequestInfo | URL, init?: RequestInit) => {
      markStarted();
      return await new Promise<Response>((_resolve, reject) => {
        const signal = init?.signal;
        const rejectAborted = () => reject(abortReasonError(signal?.reason));
        if (signal?.aborted) {
          rejectAborted();
        } else {
          signal?.addEventListener("abort", rejectAborted, { once: true });
        }
      });
    });

    const operation = mistralMediaUnderstandingProvider.extractDocumentText!({
      buffer: Buffer.from("pdf"),
      fileName: "doc.pdf",
      mime: "application/pdf",
      pageNumbers: [1],
      apiKey: "test-mistral-key",
      timeoutMs: 5000,
      signal: controller.signal,
      fetchFn,
    });
    await started;
    controller.abort(new Error("cancelled OCR"));

    await expect(operation).rejects.toThrow("cancelled OCR");
  });

  it("applies the OCR request timeout", async () => {
    vi.useFakeTimers();
    try {
      const fetchFn = withFetchPreconnect(
        async (_input: RequestInfo | URL, init?: RequestInit) =>
          await new Promise<Response>((_resolve, reject) => {
            const signal = init?.signal;
            const rejectAborted = () => reject(abortReasonError(signal?.reason));
            if (signal?.aborted) {
              rejectAborted();
            } else {
              signal?.addEventListener("abort", rejectAborted, { once: true });
            }
          }),
      );

      const rejection = expect(extractOcr(fetchFn, { timeoutMs: 5 })).rejects.toThrow("timed out");
      await vi.advanceTimersByTimeAsync(5);
      await rejection;
    } finally {
      vi.useRealTimers();
    }
  });

  it("redacts the API key from OCR HTTP failures", async () => {
    const apiKey = "mistral-secret-that-must-not-leak";
    const fetchFn = withFetchPreconnect(
      async () =>
        new Response(JSON.stringify({ message: `invalid credential ${apiKey}` }), {
          status: 401,
          headers: { "content-type": "application/json" },
        }),
    );

    const error = await mistralMediaUnderstandingProvider.extractDocumentText!({
      buffer: Buffer.from("pdf"),
      fileName: "doc.pdf",
      mime: "application/pdf",
      pageNumbers: [1],
      apiKey,
      timeoutMs: 5000,
      fetchFn,
    }).catch((caught: unknown) => caught);

    expect(String(error)).not.toContain(apiKey);
    expect(String(error)).toContain("Mistral OCR failed");
  });

  it.each([
    {
      name: "omitted page selection",
      overrides: () => ({ pageNumbers: undefined }),
      error: "explicit nonempty page selection",
    },
    {
      name: "empty page selection",
      overrides: () => ({ pageNumbers: [] }),
      error: "explicit nonempty page selection",
    },
    {
      name: "too many selected pages",
      overrides: () => ({ pageNumbers: Array.from({ length: 1001 }, (_, index) => index + 1) }),
      error: "1000-page limit",
    },
    {
      name: "page outside the document limit",
      overrides: () => ({ pageNumbers: [1001] }),
      error: "Invalid Mistral OCR page number: 1001",
    },
    {
      name: "oversized full document with one selected page",
      overrides: () => ({ documentPageCount: 1001, pageNumbers: [1] }),
      error: "document page count must be a positive integer no greater than 1000",
    },
    {
      name: "invalid full-document page count",
      overrides: () => ({ documentPageCount: 0 }),
      error: "document page count must be a positive integer no greater than 1000",
    },
    {
      name: "page outside the verified document",
      overrides: () => ({ documentPageCount: 1, pageNumbers: [2] }),
      error: "Invalid Mistral OCR page number: 2",
    },
    {
      name: "oversized PDF",
      overrides: () => ({ buffer: Buffer.alloc(50_000_001) }),
      error: "no larger than 50 MB",
    },
    { name: "empty PDF", overrides: () => ({ buffer: Buffer.alloc(0) }), error: "nonempty PDF" },
    {
      name: "non-PDF upload",
      overrides: () => ({ mime: "image/png" }),
      error: "application/pdf input",
    },
    {
      name: "moving model alias",
      overrides: () => ({ model: "mistral-ocr-latest" }),
      error: "pinned model mistral-ocr-4-1",
    },
    {
      name: "older OCR model",
      overrides: () => ({ model: "mistral-ocr-2603" }),
      error: "pinned model mistral-ocr-4-1",
    },
    {
      name: "unknown OCR endpoint",
      overrides: () => ({ baseUrl: "https://custom.mistral.example/v1" }),
      error: "provider-owned",
    },
    {
      name: "environment proxy override",
      overrides: () => ({ request: { proxy: { mode: "env-proxy" as const } } }),
      error: "requires a direct connection",
    },
    {
      name: "explicit proxy override",
      overrides: () => ({
        request: { proxy: { mode: "explicit-proxy" as const, url: "https://proxy.invalid" } },
      }),
      error: "requires a direct connection",
    },
    {
      name: "TLS override",
      overrides: () => ({ request: { tls: { serverName: "relay.invalid" } } }),
      error: "requires a direct connection",
    },
    {
      name: "private network override",
      overrides: () => ({ request: { allowPrivateNetwork: true } }),
      error: "requires a direct connection",
    },
    {
      name: "unbounded timeout",
      overrides: () => ({ timeoutMs: Infinity }),
      error: "finite positive timeout",
    },
  ])("rejects $name before any upload", async ({ overrides, error }) => {
    const fetchFn = withFetchPreconnect(vi.fn());
    await expect(extractOcr(fetchFn, overrides())).rejects.toThrow(error);
    expect(fetchFn).not.toHaveBeenCalled();
  });

  it("sorts noncontiguous page outputs and preserves the highest bounded page number", async () => {
    const { fetchFn, getRequest } = createRequestCaptureJsonFetch({
      ...OCR_RESPONSE,
      pages: [{ ...OCR_PAGE, index: 999, markdown: "Last" }, OCR_PAGE],
      usage_info: { pages_processed: 2 },
    });
    const result = await extractOcr(fetchFn, { pageNumbers: [1000, 1] });
    expect(JSON.parse(requestBodyText(getRequest().init?.body))).toMatchObject({
      model: OCR_MODEL,
      include_image_base64: true,
      pages: [0, 999],
    });
    expect(result.pages.map((page) => page.index)).toEqual([0, 999]);
    expect(result.text).toBe("<!-- page:1 -->\nHello\n\n<!-- page:1000 -->\nLast");
  });

  it("honors explicit SDK request auth instead of the legacy key field", async () => {
    const { fetchFn, getRequest } = createRequestCaptureJsonFetch(OCR_RESPONSE);
    await extractOcr(fetchFn, { auth: { kind: "api-key", apiKey: "explicit-test-key" } });
    expect(new Headers(getRequest().init?.headers).get("authorization")).toBe(
      "Bearer explicit-test-key",
    );
  });

  it.each([
    "mistral-ocr-2603",
    "mistral-ocr-2607",
    "mistral-ocr-latest",
    "mistral-ocr-4-1-latest",
    "gemini-2.5-flash",
  ])("rejects observed model %s that cannot prove the requested pin", (model) =>
    withFrozenClock(async () => {
      const { fetchFn } = createRequestCaptureJsonFetch({ ...OCR_RESPONSE, model });
      await expect(extractOcr(fetchFn)).rejects.toThrow(
        "does not match the requested mistral-ocr-4-1 pin",
      );
    }),
  );

  it("retains an explicit provider snapshot suffix of the requested model", async () => {
    const { fetchFn } = createRequestCaptureJsonFetch({
      ...OCR_RESPONSE,
      model: "mistral-ocr-4-1-2607",
    });
    expect((await extractOcr(fetchFn)).model).toBe("mistral-ocr-4-1-2607");
  });

  it.each([
    { mime: "image/png", bytes: PNG_BASE64, dataUrl: true },
    {
      mime: "image/jpeg",
      bytes: JPEG_BASE64,
      dataUrl: false,
    },
    { mime: "image/webp", bytes: WEBP_BASE64, dataUrl: true },
  ])(
    "preserves $mime diagram payloads and their page metadata",
    async ({ mime, bytes, dataUrl }) => {
      const { fetchFn } = createRequestCaptureJsonFetch({
        ...OCR_RESPONSE,
        pages: [
          {
            ...OCR_PAGE,
            markdown: "![diagram](diagram)",
            images: [
              {
                id: "diagram",
                top_left_x: 1,
                top_left_y: 2,
                bottom_right_x: 3,
                bottom_right_y: 4,
                image_base64: dataUrl ? `data:${mime};base64,${bytes}` : bytes,
              },
            ],
          },
        ],
      });
      const result = await extractOcr(fetchFn);
      expect(result.pages[0]?.images).toEqual([
        {
          id: "diagram",
          topLeftX: 1,
          topLeftY: 2,
          bottomRightX: 3,
          bottomRightY: 4,
          imageBase64: bytes,
          imageMimeType: mime,
        },
      ]);
    },
  );

  it.each([
    "%%%",
    "Zm9v",
    `data:image/jpeg;base64,${PNG_BASE64}`,
    `data:image/svg+xml;base64,${PNG_BASE64}`,
  ])("rejects malformed or mismatched diagram bytes", async (imageBase64) => {
    const { fetchFn } = createRequestCaptureJsonFetch({
      ...OCR_RESPONSE,
      pages: [
        {
          ...OCR_PAGE,
          images: [
            {
              id: "bad",
              top_left_x: null,
              top_left_y: null,
              bottom_right_x: null,
              bottom_right_y: null,
              image_base64: imageBase64,
            },
          ],
        },
      ],
    });
    await expect(extractOcr(fetchFn)).rejects.toThrow("invalid image at page position 0");
  });

  it.each([
    { name: "PNG signature only", bytes: () => Buffer.from(PNG_BASE64, "base64").subarray(0, 8) },
    {
      name: "PNG header without pixels",
      bytes: () => Buffer.from(PNG_BASE64, "base64").subarray(0, 33),
    },
    {
      name: "truncated PNG pixels",
      bytes: () => Buffer.from(PNG_BASE64, "base64").subarray(0, 45),
    },
    { name: "truncated JPEG", bytes: () => Buffer.from(JPEG_BASE64, "base64").subarray(0, 346) },
    {
      name: "WebP container header only",
      bytes: () => Buffer.from(WEBP_BASE64, "base64").subarray(0, 12),
    },
    {
      name: "truncated WebP pixels",
      bytes: () => Buffer.from(WEBP_BASE64, "base64").subarray(0, 150),
    },
  ])("rejects $name before returning images for paid analysis", async ({ bytes }) => {
    const { fetchFn } = createRequestCaptureJsonFetch({
      ...OCR_RESPONSE,
      pages: [
        {
          ...OCR_PAGE,
          images: [
            {
              id: "truncated",
              top_left_x: null,
              top_left_y: null,
              bottom_right_x: null,
              bottom_right_y: null,
              image_base64: bytes().toString("base64"),
            },
          ],
        },
      ],
    });
    await expect(extractOcr(fetchFn)).rejects.toThrow();
  });

  it("rejects image payloads above the aggregate decoded-byte budget", async () => {
    const imageBytes = Buffer.alloc(8 * 1024 * 1024 + 1);
    Buffer.from(PNG_BASE64, "base64").copy(imageBytes);
    const { fetchFn } = createRequestCaptureJsonFetch({
      ...OCR_RESPONSE,
      pages: [
        {
          ...OCR_PAGE,
          images: [
            {
              id: "large",
              top_left_x: null,
              top_left_y: null,
              bottom_right_x: null,
              bottom_right_y: null,
              image_base64: imageBytes.toString("base64"),
            },
          ],
        },
      ],
    });
    await expect(extractOcr(fetchFn)).rejects.toThrow("8 MB aggregate limit");
  });

  it("cancels an overflowing provider body without retrying the paid POST", async () => {
    const cancel = vi.fn();
    const body = new ReadableStream<Uint8Array>({
      start(controller) {
        controller.enqueue(new Uint8Array(16 * 1024 * 1024 + 1));
      },
      cancel,
    });
    const fetchFn = withFetchPreconnect(vi.fn(async () => new Response(body)));
    await expect(extractOcr(fetchFn)).rejects.toThrow("JSON response exceeds");
    expect(cancel).toHaveBeenCalled();
    expect(fetchFn).toHaveBeenCalledTimes(1);
  });

  it("retries one confirmed rate rejection and reuses the bounded request", async () => {
    vi.useFakeTimers();
    try {
      const bodies: string[] = [];
      const fetchFn = withFetchPreconnect(
        vi.fn(async (_input: RequestInfo | URL, init?: RequestInit) => {
          bodies.push(requestBodyText(init?.body));
          return bodies.length === 1
            ? new Response(JSON.stringify({ message: "Rate limit exceeded" }), {
                status: 429,
                headers: { "retry-after": "1" },
              })
            : new Response(JSON.stringify(OCR_RESPONSE));
        }),
      );
      const operation = extractOcr(fetchFn);
      await vi.advanceTimersByTimeAsync(0);
      await vi.advanceTimersByTimeAsync(1000);
      expect((await operation).text).toContain("Hello");
      expect(fetchFn).toHaveBeenCalledTimes(2);
      expect(bodies[0]).toBe(bodies[1]);
    } finally {
      vi.useRealTimers();
    }
  });

  it.each([
    { status: 402, message: "Payment required", error: "allowance or billing limit" },
    {
      status: 429,
      message: "Monthly API credit allowance exhausted",
      error: "allowance or billing limit",
    },
    { status: 429, message: "Quota exceeded", error: "allowance or billing limit" },
    { status: 429, message: "Rate limit", retryAfter: "60", error: "Mistral OCR failed" },
    { status: 503, message: "Service unavailable", error: "Mistral OCR failed" },
  ])("does not retry HTTP $status: $message", async ({ status, message, retryAfter, error }) => {
    const fetchFn = withFetchPreconnect(
      vi.fn(
        async () =>
          new Response(JSON.stringify({ message }), {
            status,
            ...(retryAfter ? { headers: { "retry-after": retryAfter } } : {}),
          }),
      ),
    );
    await expect(extractOcr(fetchFn)).rejects.toThrow(error);
    expect(fetchFn).toHaveBeenCalledTimes(1);
  });

  it("does not retry ambiguous network failures after uploading", async () => {
    const fetchFn = withFetchPreconnect(
      vi.fn(async () => {
        throw new TypeError("fetch failed: ECONNRESET");
      }),
    );
    await expect(extractOcr(fetchFn)).rejects.toThrow("ECONNRESET");
    expect(fetchFn).toHaveBeenCalledTimes(1);
  });

  it("does not extend the total deadline to accommodate a rate retry", () =>
    withFrozenClock(async () => {
      const fetchFn = withFetchPreconnect(
        vi.fn(async () => new Response(JSON.stringify({ message: "Rate limit" }), { status: 429 })),
      );
      await expect(extractOcr(fetchFn, { timeoutMs: 500 })).rejects.toThrow("Mistral OCR failed");
      expect(fetchFn).toHaveBeenCalledTimes(1);
    }));

  it("honors cancellation during rate-limit backoff before a second upload", async () => {
    vi.useFakeTimers();
    try {
      const controller = new AbortController();
      const fetchFn = withFetchPreconnect(
        vi.fn(async () => new Response(JSON.stringify({ message: "Rate limit" }), { status: 429 })),
      );
      const operation = extractOcr(fetchFn, { signal: controller.signal });
      const rejection = expect(operation).rejects.toMatchObject({ name: "AbortError" });
      await vi.advanceTimersByTimeAsync(0);
      controller.abort(new Error("cancelled backoff"));
      await rejection;
      expect(fetchFn).toHaveBeenCalledTimes(1);
    } finally {
      vi.useRealTimers();
    }
  });
});
