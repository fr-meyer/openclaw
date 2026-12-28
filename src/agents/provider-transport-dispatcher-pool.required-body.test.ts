import { expect, it } from "vitest";
import type { GuardedFetchOptions } from "../infra/net/fetch-guard.js";
import { withGuardedFetchRequestAuthority } from "../infra/net/fetch-request-authority.js";
import {
  closeProviderTransportDispatcherPool,
  fetchWithProviderHttpGuard,
  fetchWithProviderHttpGuardAndRequiredBody,
} from "./provider-transport-dispatcher-pool.js";

const encode = (text: string) => new TextEncoder().encode(text);
const decode = (bytes: Uint8Array) => new TextDecoder().decode(bytes);

function setup() {
  const sent: { body: string; dispatcher: unknown }[] = [];
  let lookups = 0;
  const options = (body: Uint8Array<ArrayBuffer>): GuardedFetchOptions => ({
    url: "https://fixture.invalid/messages",
    capture: false,
    proxyEnv: {},
    lookupFn: async () => {
      lookups++;
      return [{ address: "93.184.216.34", family: 4 }];
    },
    init: { method: "POST", body },
    async fetchImpl(_input, init) {
      if (!init || !(init.body instanceof Uint8Array)) {
        throw new Error("Fixture requires an encoded byte body");
      }
      sent.push({ body: decode(init.body), dispatcher: Reflect.get(init, "dispatcher") });
      return new Response(null, { status: 204 });
    },
  });
  return { options, sent, lookups: () => lookups };
}

it("keeps ordinary and verified retries on the same DNS-validated provider pool", async () => {
  const fixture = setup();
  const verified: string[] = [];
  try {
    const ordinary = await fetchWithProviderHttpGuard(fixture.options(encode("ordinary")));
    await ordinary.release();
    for (const text of ["first verified body", "retry verified body"]) {
      const guarded = await fetchWithProviderHttpGuardAndRequiredBody(
        fixture.options(encode(text)),
        (body) => {
          expect(decode(body)).toBe(text);
          verified.push(decode(body));
        },
      );
      expect(guarded.dispatcherReused).toBe(true);
      await guarded.release();
    }
    expect(fixture.lookups()).toBe(3);
    expect(verified).toEqual(["first verified body", "retry verified body"]);
    expect(fixture.sent.map(({ body }) => body)).toEqual(["ordinary", ...verified]);
    expect(Boolean(fixture.sent[0]?.dispatcher)).toBe(true);
    expect(fixture.sent[0]?.dispatcher).toBe(fixture.sent[1]?.dispatcher);
    expect(fixture.sent[1]?.dispatcher).toBe(fixture.sent[2]?.dispatcher);
  } finally {
    await closeProviderTransportDispatcherPool();
  }
});

it("does not dispatch a refused body through the provider pool", async () => {
  const fixture = setup();
  try {
    await expect(
      fetchWithProviderHttpGuardAndRequiredBody(fixture.options(encode("unexpected")), (body) => {
        if (decode(body) !== "expected") {
          throw new Error("Synthetic receipt refused");
        }
      }),
    ).rejects.toThrow("Synthetic receipt refused");
    expect(fixture.sent).toEqual([]);
  } finally {
    await closeProviderTransportDispatcherPool();
  }
});

it("rechecks existing request authority after final body verification on the pooled hop", async () => {
  const fixture = setup();
  let active = true;
  let verified = false;
  try {
    await expect(
      withGuardedFetchRequestAuthority(
        () => {
          if (!active) {
            throw new Error("Synthetic authority ended");
          }
        },
        async () =>
          await fetchWithProviderHttpGuardAndRequiredBody(
            fixture.options(encode("fixture")),
            () => {
              verified = true;
              active = false;
            },
          ),
      ),
    ).rejects.toThrow("Synthetic authority ended");
    expect(verified).toBe(true);
    expect(fixture.sent).toEqual([]);
  } finally {
    await closeProviderTransportDispatcherPool();
  }
});
