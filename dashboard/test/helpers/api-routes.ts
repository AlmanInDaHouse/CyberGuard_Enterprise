import type { Mock } from "vitest";

/** The api's answer to one read: its status and its JSON body. */
export type Answer = [status: number, body?: unknown];

/**
 * Answer the page's reads by the api's path, so a page that reads several routes is answered
 * whatever their order. A path the routes do not name answers 500, which fails the page: a test
 * names every read it expects.
 */
export function answerByPath(fetchMock: Mock, routes: Record<string, Answer | Answer[]>): void {
  const queued = new Map<string, Answer[]>();
  for (const [path, answer] of Object.entries(routes)) {
    queued.set(path, Array.isArray(answer[0]) ? [...(answer as Answer[])] : [answer as Answer]);
  }
  fetchMock.mockImplementation(async (url: URL | string) => {
    const path = new URL(String(url)).pathname;
    const answers = queued.get(path);
    // The last answer of a path stays, for a page read again.
    const answer = answers && answers.length > 1 ? answers.shift() : answers?.[0];
    if (answer === undefined) return new Response(null, { status: 500 });
    const [status, body] = answer;
    return new Response(body === undefined ? null : JSON.stringify(body), { status });
  });
}

/** The URLs the page read, in their order. */
export function readUrls(fetchMock: Mock): URL[] {
  return fetchMock.mock.calls.map(([url]) => new URL(String(url)));
}
