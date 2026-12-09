import { useEffect, useState } from 'react'

export function useEventStream(onEvent: () => void) {
  const [connected, setConnected] = useState(false)

  useEffect(() => {
    const source = new EventSource('/api/events')
    source.onopen = () => setConnected(true)
    source.onerror = () => setConnected(false)
    const refresh = () => onEvent()
    source.addEventListener('ready', () => setConnected(true))
    source.addEventListener('receipt', refresh)
    source.addEventListener('approval', refresh)
    return () => source.close()
  }, [onEvent])

  return connected
}
