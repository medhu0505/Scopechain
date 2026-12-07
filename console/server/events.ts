import type { ServerResponse } from 'node:http'

export type ConsoleEvent = 'receipt' | 'approval'

export class EventHub {
  private readonly clients = new Set<ServerResponse>()
  private nextId = 0

  addClient(response: ServerResponse): () => void {
    this.clients.add(response)
    const heartbeat = setInterval(() => {
      if (!response.destroyed && !response.writableEnded) response.write(': keep-alive\n\n')
    }, 20_000)
    heartbeat.unref()
    const remove = () => {
      clearInterval(heartbeat)
      this.clients.delete(response)
    }
    response.once('close', remove)
    response.once('error', remove)
    return remove
  }

  publish(event: ConsoleEvent, data: unknown): void {
    const payload = `id: ${++this.nextId}\nevent: ${event}\ndata: ${JSON.stringify(data)}\n\n`
    for (const client of this.clients) {
      if (client.destroyed || client.writableEnded) {
        this.clients.delete(client)
        continue
      }
      client.write(payload)
    }
  }
}
