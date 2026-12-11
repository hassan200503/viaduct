var __defProp = Object.defineProperty;
var __name = (target, value) => __defProp(target, "name", { value, configurable: true });

// src/worker.js
import squeezeWasm from "./cf018413a4075d30a0da673646585cf7a2851dcb-viaduct_squeeze.wasm";

// src/lib.js
function parseTarget(requestUrl) {
  const u = new URL(requestUrl).searchParams.get("u");
  if (!u) return null;
  let target;
  try {
    target = new URL(u);
  } catch {
    return null;
  }
  if (target.protocol !== "http:" && target.protocol !== "https:") return null;
  return target;
}
__name(parseTarget, "parseTarget");
function squeezable(contentType) {
  return (contentType || "").toLowerCase().split(";")[0].trim() === "text/html";
}
__name(squeezable, "squeezable");
function injectBase(html, targetUrl) {
  const head = html.slice(0, 4096).toLowerCase();
  if (head.includes("<base")) return html;
  const tag = `<base href="${targetUrl.origin}${targetUrl.pathname.replace(/[^/]*$/, "")}">`;
  const m = html.slice(0, 4096).match(/<head[^>]*>/i);
  if (m) {
    const at = m.index + m[0].length;
    return html.slice(0, at) + tag + html.slice(at);
  }
  return tag + html;
}
__name(injectBase, "injectBase");

// src/worker.js
var instance = new WebAssembly.Instance(squeezeWasm);
var e = instance.exports;
function writeBuf(str) {
  const bytes = new TextEncoder().encode(str);
  const ptr = e.vs_alloc(bytes.length);
  if (!ptr) throw new Error("vs_alloc failed");
  new Uint8Array(e.memory.buffer, ptr, bytes.length).set(bytes);
  return [ptr, bytes.length];
}
__name(writeBuf, "writeBuf");
function engineSqueeze(text) {
  const [p, n] = writeBuf(text);
  let packed;
  try {
    packed = e.vs_squeeze(p, n);
  } finally {
    e.vs_dealloc(p, n);
  }
  const rptr = Number(packed >> 32n);
  const rlen = Number(packed & 0xffffffffn);
  if (rptr === 0 && rlen === 0) return null;
  try {
    return new TextDecoder().decode(
      new Uint8Array(e.memory.buffer, rptr, rlen)
    );
  } finally {
    e.vs_dealloc(rptr, rlen);
  }
}
__name(engineSqueeze, "engineSqueeze");
function engineBlocked(url) {
  const [p, n] = writeBuf(url);
  try {
    return e.vs_is_blocked(p, n) === 1;
  } finally {
    e.vs_dealloc(p, n);
  }
}
__name(engineBlocked, "engineBlocked");
var MAX_BUFFER = 4 * 1024 * 1024;
var worker_default = {
  async fetch(request) {
    const target = parseTarget(request.url);
    if (!target) {
      return new Response(
        "viaduct-squeeze proxy\n\nGET /?u=https%3A%2F%2Ftmu.ac.ke%2Flibrary\n",
        { status: 400, headers: { "content-type": "text/plain; charset=utf-8" } }
      );
    }
    if (engineBlocked(target.href)) {
      return new Response("blocked by viaduct-squeeze (ad/tracker host)", {
        status: 403,
        headers: { "content-type": "text/plain; charset=utf-8" }
      });
    }
    const fwdHeaders = new Headers(request.headers);
    fwdHeaders.set("Referer", target.origin + "/");
    fwdHeaders.delete("Host");
    let upstream;
    try {
      upstream = await fetch(target.href, {
        method: request.method,
        headers: fwdHeaders,
        body: ["GET", "HEAD"].includes(request.method) ? void 0 : request.body,
        redirect: "follow"
      });
    } catch (err) {
      return new Response(`upstream fetch failed: ${err}`, {
        status: 502,
        headers: { "content-type": "text/plain; charset=utf-8" }
      });
    }
    const contentType = upstream.headers.get("content-type") || "";
    if (!squeezable(contentType) || !upstream.body) {
      const passthrough = new Response(upstream.body, upstream);
      passthrough.headers.set("X-Viaduct-Squeeze", "passthrough");
      return passthrough;
    }
    const raw = new Uint8Array(await upstream.arrayBuffer());
    if (raw.byteLength > MAX_BUFFER) {
      const rawResp = new Response(raw, upstream);
      rawResp.headers.set("X-Viaduct-Squeeze", "too-large-passthrough");
      return rawResp;
    }
    let text;
    try {
      text = new TextDecoder("utf-8", { fatal: false }).decode(raw);
    } catch {
      const rawResp = new Response(raw, upstream);
      rawResp.headers.set("X-Viaduct-Squeeze", "decode-fail-passthrough");
      return rawResp;
    }
    let out = text;
    let squeezed = false;
    try {
      const s = engineSqueeze(text);
      if (s !== null) {
        out = s;
        squeezed = true;
      }
    } catch {
    }
    try {
      out = injectBase(out, target);
    } catch {
    }
    const outBytes = new TextEncoder().encode(out);
    const headers = new Headers(upstream);
    headers.delete("content-length");
    headers.set(
      "X-Viaduct-Squeeze",
      `from=${raw.byteLength} to=${outBytes.byteLength} pct=${raw.byteLength ? Math.round(100 * (raw.byteLength - outBytes.byteLength) / raw.byteLength) : 0}${squeezed ? "" : " engine=fail-open"}`
    );
    return new Response(outBytes, { status: upstream.status, headers });
  }
};

// ../../../AppData/Local/npm-cache/_npx/32026684e21afda6/node_modules/wrangler/templates/middleware/middleware-ensure-req-body-drained.ts
var drainBody = /* @__PURE__ */ __name(async (request, env, _ctx, middlewareCtx) => {
  try {
    return await middlewareCtx.next(request, env);
  } finally {
    try {
      if (request.body !== null && !request.bodyUsed) {
        const reader = request.body.getReader();
        while (!(await reader.read()).done) {
        }
      }
    } catch (e2) {
      console.error("Failed to drain the unused request body.", e2);
    }
  }
}, "drainBody");
var middleware_ensure_req_body_drained_default = drainBody;

// ../../../AppData/Local/npm-cache/_npx/32026684e21afda6/node_modules/wrangler/templates/middleware/middleware-miniflare3-json-error.ts
function reduceError(e2) {
  return {
    name: e2?.name,
    message: e2?.message ?? String(e2),
    stack: e2?.stack,
    cause: e2?.cause === void 0 ? void 0 : reduceError(e2.cause)
  };
}
__name(reduceError, "reduceError");
var jsonError = /* @__PURE__ */ __name(async (request, env, _ctx, middlewareCtx) => {
  try {
    return await middlewareCtx.next(request, env);
  } catch (e2) {
    const error = reduceError(e2);
    const body = JSON.stringify(error);
    const headers = {
      "Content-Type": "application/json",
      "MF-Experimental-Error-Stack": "true"
    };
    const encoded = encodeURIComponent(body);
    if (encoded.length <= 8192) {
      headers["MF-Experimental-Error-Stack-Payload"] = encoded;
    }
    return new Response(body, { status: 500, headers });
  }
}, "jsonError");
var middleware_miniflare3_json_error_default = jsonError;

// .wrangler/tmp/bundle-ugdbwq/middleware-insertion-facade.js
var __INTERNAL_WRANGLER_MIDDLEWARE__ = [
  middleware_ensure_req_body_drained_default,
  middleware_miniflare3_json_error_default
];
var middleware_insertion_facade_default = worker_default;

// ../../../AppData/Local/npm-cache/_npx/32026684e21afda6/node_modules/wrangler/templates/middleware/common.ts
var __facade_middleware__ = [];
function __facade_register__(...args) {
  __facade_middleware__.push(...args.flat());
}
__name(__facade_register__, "__facade_register__");
function __facade_invokeChain__(request, env, ctx, dispatch, middlewareChain) {
  const [head, ...tail] = middlewareChain;
  const middlewareCtx = {
    dispatch,
    next(newRequest, newEnv) {
      return __facade_invokeChain__(newRequest, newEnv, ctx, dispatch, tail);
    }
  };
  return head(request, env, ctx, middlewareCtx);
}
__name(__facade_invokeChain__, "__facade_invokeChain__");
function __facade_invoke__(request, env, ctx, dispatch, finalMiddleware) {
  return __facade_invokeChain__(request, env, ctx, dispatch, [
    ...__facade_middleware__,
    finalMiddleware
  ]);
}
__name(__facade_invoke__, "__facade_invoke__");

// .wrangler/tmp/bundle-ugdbwq/middleware-loader.entry.ts
var __Facade_ScheduledController__ = class ___Facade_ScheduledController__ {
  constructor(scheduledTime, cron, noRetry) {
    this.scheduledTime = scheduledTime;
    this.cron = cron;
    this.#noRetry = noRetry;
  }
  scheduledTime;
  cron;
  static {
    __name(this, "__Facade_ScheduledController__");
  }
  #noRetry;
  noRetry() {
    if (!(this instanceof ___Facade_ScheduledController__)) {
      throw new TypeError("Illegal invocation");
    }
    this.#noRetry();
  }
};
function wrapExportedHandler(worker) {
  if (__INTERNAL_WRANGLER_MIDDLEWARE__ === void 0 || __INTERNAL_WRANGLER_MIDDLEWARE__.length === 0) {
    return worker;
  }
  for (const middleware of __INTERNAL_WRANGLER_MIDDLEWARE__) {
    __facade_register__(middleware);
  }
  const fetchDispatcher = /* @__PURE__ */ __name(function(request, env, ctx) {
    if (worker.fetch === void 0) {
      throw new Error("Handler does not export a fetch() function.");
    }
    return worker.fetch(request, env, ctx);
  }, "fetchDispatcher");
  return {
    ...worker,
    fetch(request, env, ctx) {
      const dispatcher = /* @__PURE__ */ __name(function(type, init) {
        if (type === "scheduled" && worker.scheduled !== void 0) {
          const controller = new __Facade_ScheduledController__(
            Date.now(),
            init.cron ?? "",
            () => {
            }
          );
          return worker.scheduled(controller, env, ctx);
        }
      }, "dispatcher");
      return __facade_invoke__(request, env, ctx, dispatcher, fetchDispatcher);
    }
  };
}
__name(wrapExportedHandler, "wrapExportedHandler");
function wrapWorkerEntrypoint(klass) {
  if (__INTERNAL_WRANGLER_MIDDLEWARE__ === void 0 || __INTERNAL_WRANGLER_MIDDLEWARE__.length === 0) {
    return klass;
  }
  for (const middleware of __INTERNAL_WRANGLER_MIDDLEWARE__) {
    __facade_register__(middleware);
  }
  return class extends klass {
    #fetchDispatcher = /* @__PURE__ */ __name((request, env, ctx) => {
      this.env = env;
      this.ctx = ctx;
      if (super.fetch === void 0) {
        throw new Error("Entrypoint class does not define a fetch() function.");
      }
      return super.fetch(request);
    }, "#fetchDispatcher");
    #dispatcher = /* @__PURE__ */ __name((type, init) => {
      if (type === "scheduled" && super.scheduled !== void 0) {
        const controller = new __Facade_ScheduledController__(
          Date.now(),
          init.cron ?? "",
          () => {
          }
        );
        return super.scheduled(controller);
      }
    }, "#dispatcher");
    fetch(request) {
      return __facade_invoke__(
        request,
        this.env,
        this.ctx,
        this.#dispatcher,
        this.#fetchDispatcher
      );
    }
  };
}
__name(wrapWorkerEntrypoint, "wrapWorkerEntrypoint");
var WRAPPED_ENTRY;
if (typeof middleware_insertion_facade_default === "object") {
  WRAPPED_ENTRY = wrapExportedHandler(middleware_insertion_facade_default);
} else if (typeof middleware_insertion_facade_default === "function") {
  WRAPPED_ENTRY = wrapWorkerEntrypoint(middleware_insertion_facade_default);
}
var middleware_loader_entry_default = WRAPPED_ENTRY;
export {
  __INTERNAL_WRANGLER_MIDDLEWARE__,
  middleware_loader_entry_default as default
};
//# sourceMappingURL=worker.js.map
