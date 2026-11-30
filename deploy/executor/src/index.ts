import { Container, getContainer } from '@cloudflare/containers';

// The public runnable URL for Assay's registration. The Worker answers /health itself and hands every POST to one
// container running the kit's reference executor. Request bodies are never logged or stored: a log line carries the
// path, size, status and duration only. The node's public check pairs pass through and are forgotten.

export class Executor extends Container {
  defaultPort = 8080;
  // Registration to Active takes about 3.5 hours on testnet; the container sleeps once the checks are over.
  sleepAfter = '6h';
  enableInternet = false;
}

interface Env { EXECUTOR: DurableObjectNamespace<Executor> }

// Loading the 1.7 GB MiniCheck foundation takes a while before the executor opens its port.
const START = { ports: 8080, cancellationOptions: { portReadyTimeoutMS: 600_000, waitInterval: 1_000 } };

export default {
  async fetch(request: Request, env: Env): Promise<Response> {
    const path = new URL(request.url).pathname;
    if (request.method === 'GET' && path === '/health') return Response.json({ status: 'ok', service: 'assay-executor' });
    const executor = getContainer(env.EXECUTOR, 'assay');
    if (request.method === 'GET' && path === '/warm') {
      await executor.startAndWaitForPorts(START);
      return Response.json({ status: 'warm' });
    }
    if (request.method !== 'POST') return new Response('POST a scoring batch.', { status: 405 });
    const started = Date.now();
    await executor.startAndWaitForPorts(START);
    const response = await executor.fetch(request);
    console.log(JSON.stringify({ path, bytes: Number(request.headers.get('content-length') ?? 0), status: response.status, ms: Date.now() - started }));
    return response;
  },
} satisfies ExportedHandler<Env>;
