const token = process.env.HF_TOKEN;
export async function ask(q: string): Promise<Response> {
  return fetch("https://api.service.example/v1/ask", {
    headers: { Authorization: `Bearer ${token}` },
    body: JSON.stringify({ q }),
  });
}
