/**
 * HAR 1.2 export from Traffic records — evidence artifacts that any browser or
 * proxy can open. Pure shaping function; the server writes the file.
 */

const httpVersion = "HTTP/1.1";

function harHeaders(headers) {
  return (headers || []).map(([name, value]) => ({ name, value }));
}

function harBody(body, mimeType) {
  if (!body) return undefined;
  return {
    mimeType: mimeType || "application/octet-stream",
    text: body.base64 ? body.text : body.text,
    ...(body.base64 ? { encoding: "base64" } : {}),
    ...(body.cut ? { comment: "truncated when recorded" } : {}),
  };
}

/** One Traffic record → one HAR entry. */
export function harEntry(record) {
  const time = Number(record.time) || Date.now();
  const duration = Number(record.duration) || 0;
  const entry = {
    startedDateTime: new Date(time).toISOString(),
    time: duration,
    request: {
      method: record.method || "GET",
      url: record.url || "",
      httpVersion,
      cookies: [],
      headers: harHeaders(record.requestHeaders),
      queryString: [],
      headersSize: -1,
      bodySize: record.requestBody?.size ?? -1,
    },
    response: {
      status: Number(record.status) || 0,
      statusText: record.statusText || "",
      httpVersion,
      cookies: [],
      headers: harHeaders(record.responseHeaders),
      redirectURL: record.note && /redirect/i.test(record.note) ? record.url : "",
      headersSize: -1,
      bodySize: record.responseBody?.size ?? -1,
    },
    cache: {},
    timings: {
      send: 0,
      wait: duration,
      receive: 0,
    },
    _offsecBrowser: {
      id: record.id,
      slot: record.slot ?? null,
      source: record.source || "browser",
      resourceType: record.type || "",
      ...(record.error ? { error: record.error } : {}),
      ...(record.mimeType ? { mimeType: record.mimeType } : {}),
    },
  };
  if (record.requestBody) {
    entry.request.postData = harBody(record.requestBody, record.requestBody.mimeType);
  }
  if (record.responseBody || record.error) {
    entry.response.content = harBody(
      record.responseBody,
      record.mimeType || record.responseBody?.mimeType,
    );
    if (!entry.response.content) {
      entry.response.content = {
        mimeType: "text/plain",
        text: record.error || "",
        comment: "request failed",
      };
    }
  }
  return entry;
}

/** All records → a HAR 1.2 document. */
export function harExport(records, { creatorName = "offsec-browser", creatorVersion = "0.3.0" } = {}) {
  return {
    log: {
      version: "1.2",
      creator: { name: creatorName, version: creatorVersion },
      entries: (records || []).map(harEntry),
    },
  };
}