export async function ask(q: string): Promise<Response> {
  return fetch("https://api.service.example/v1/ask", {
    headers: { Authorization: "Bearer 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" },
    body: JSON.stringify({ q }),
  });
}
export const sentryToken = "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";
