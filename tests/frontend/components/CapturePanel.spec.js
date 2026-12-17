/** components/monitoring/CapturePanel.vue: on-demand capture status, the
 *  admin-only Start/Stop, continuous mode, the list, Download and Analyze. */
import { shallowMount } from '@vue/test-utils'
import CapturePanel from '~/components/monitoring/CapturePanel.vue'

const LIMITS = { default_seconds: 600, max_seconds: 86400, max_bytes: 2147483648, retention_seconds: 86400 }
const RUNNING = { id: '20261216-101500', name: 'test', status: 'running', started: 1797408900,
                  ends_at: 1797409500, max_bytes: 2147483648, size_bytes: 1073741824, files: 1 }
const FINISHED = { id: '20261216-090000', name: 'old one', status: 'finished', started: 1797404400,
                   stopped_at: 1797405000, size_bytes: 1000, files: 1, stop_reason: 'duration reached' }

function mountPanel(json, { isAdmin = true, apiFetch = jest.fn(), push = jest.fn() } = {}) {
  return shallowMount(CapturePanel, {
    mocks: {
      $api: { json, url: (p) => p },
      $apiFetch: apiFetch,
      $store: { state: { auth: { isAdmin } } },
      $router: { push },
    },
  })
}

function sensor(status) {
  return jest.fn((path) => {
    if (path === '/v1/captures/status') return Promise.resolve(status())
    if (path === '/v1/captures') return Promise.resolve({ captures: [FINISHED] })
    return Promise.resolve({})
  })
}

const flush = () => new Promise((r) => setTimeout(r, 0))

afterEach(() => jest.useRealTimers())

describe('CapturePanel', () => {
  test('idle on-demand: admins get the start form with the sensor default', async () => {
    const wrapper = mountPanel(sensor(() => ({ mode: 'on-demand', capturing: false, current: null, limits: LIMITS })))
    await flush()
    expect(wrapper.vm.minutes).toBe(10)
    expect(wrapper.vm.maxMinutes).toBe(1440)
    expect(wrapper.vm.captures).toEqual([FINISHED])
    expect(wrapper.text()).toContain('Start capture')
    wrapper.destroy()
  })

  test('reports the status, or the failure, to the page', async () => {
    const status = { mode: 'on-demand', capturing: false, current: null, limits: LIMITS }
    const wrapper = mountPanel(sensor(() => status))
    await flush()
    expect(wrapper.emitted('status')[0]).toEqual([status])
    wrapper.destroy()

    const failing = mountPanel(jest.fn(() => Promise.reject(new Error("Could not get the sensor's capture status"))))
    await flush()
    expect(failing.emitted('status-error')[0]).toEqual(["Could not get the sensor's capture status"])
    expect(failing.emitted('status')).toBeUndefined()
    failing.destroy()
  })

  test('non-admins cannot start', async () => {
    const wrapper = mountPanel(sensor(() => ({ mode: 'on-demand', capturing: false, current: null, limits: LIMITS })),
                               { isAdmin: false })
    await flush()
    expect(wrapper.text()).not.toContain('Start capture')
    expect(wrapper.text()).toContain('Only admins can start one')
    wrapper.destroy()
  })

  test('start sends the name and minutes', async () => {
    let current = null
    const json = jest.fn((path, options) => {
      if (path === '/v1/captures/start') { current = RUNNING; return Promise.resolve(RUNNING) }
      if (path === '/v1/captures/status') return Promise.resolve({ mode: 'on-demand', current, limits: LIMITS })
      if (path === '/v1/captures') return Promise.resolve({ captures: current ? [RUNNING] : [] })
      return Promise.reject(new Error(path))
    })
    const wrapper = mountPanel(json)
    await flush()
    await wrapper.setData({ name: ' test ', minutes: 5 })
    await wrapper.vm.start()
    const call = json.mock.calls.find((c) => c[0] === '/v1/captures/start')
    expect(JSON.parse(call[1].body)).toEqual({ duration_minutes: 5, name: 'test' })
    expect(wrapper.vm.current).toEqual(RUNNING)
    expect(wrapper.vm.sizePercent).toBe(50)
    expect(wrapper.vm.modeLabel).toBe('capturing')
    wrapper.destroy()
  })

  test('a duration above the limit is refused before calling the backend', async () => {
    const json = sensor(() => ({ mode: 'on-demand', current: null, limits: LIMITS }))
    const wrapper = mountPanel(json)
    await flush()
    await wrapper.setData({ minutes: 2000 })
    await wrapper.vm.start()
    expect(wrapper.vm.error).toBe('The duration must be between 1 and 1440 minutes.')
    expect(json.mock.calls.some((c) => c[0] === '/v1/captures/start')).toBe(false)
    wrapper.destroy()
  })

  test('a refused start shows the backend message', async () => {
    const json = jest.fn((path) => {
      if (path === '/v1/captures/start') return Promise.reject(new Error('A capture is already running'))
      if (path === '/v1/captures/status') return Promise.resolve({ mode: 'on-demand', current: null, limits: LIMITS })
      return Promise.resolve({ captures: [] })
    })
    const wrapper = mountPanel(json)
    await flush()
    await wrapper.vm.start()
    expect(wrapper.vm.error).toBe('A capture is already running')
    wrapper.destroy()
  })

  test('continuous mode has no start or stop', async () => {
    const wrapper = mountPanel(sensor(() => ({ mode: 'continuous', current: { ...RUNNING, name: 'continuous', max_bytes: null, ends_at: null }, limits: LIMITS })))
    await flush()
    expect(wrapper.vm.continuous).toBe(true)
    expect(wrapper.text()).not.toContain('Start capture')
    expect(wrapper.text()).not.toContain('Stop')
    expect(wrapper.text()).toContain('captures continuously')
    wrapper.destroy()
  })

  test('status is polled every 5 s while capturing, every 30 s when idle', async () => {
    jest.useFakeTimers()
    let current = RUNNING
    const json = sensor(() => ({ mode: 'on-demand', current, limits: LIMITS }))
    const wrapper = mountPanel(json)
    await Promise.resolve(); await Promise.resolve(); await Promise.resolve(); await Promise.resolve()
    const statusCalls = () => json.mock.calls.filter((c) => c[0] === '/v1/captures/status').length
    expect(statusCalls()).toBe(1)
    current = null
    jest.advanceTimersByTime(5000)
    for (let i = 0; i < 6; i++) await Promise.resolve()
    expect(statusCalls()).toBe(2)
    jest.advanceTimersByTime(5000)
    expect(statusCalls()).toBe(2) // idle now: next poll after 30 s
    jest.advanceTimersByTime(25000)
    expect(statusCalls()).toBe(3)
    wrapper.destroy()
  })

  test('an unreachable sensor is shown', async () => {
    const json = jest.fn(() => Promise.reject(new Error('The sensor is not reachable')))
    const wrapper = mountPanel(json)
    await flush()
    expect(wrapper.vm.error).toBe('The sensor is not reachable')
    wrapper.destroy()
  })

  test('download saves the file and Analyze opens the Analyze page', async () => {
    const blob = new Blob(['pcap'])
    const apiFetch = jest.fn(() => Promise.resolve({ ok: true, blob: () => Promise.resolve(blob) }))
    const push = jest.fn()
    global.URL.createObjectURL = jest.fn(() => 'blob:x')
    global.URL.revokeObjectURL = jest.fn()
    const wrapper = mountPanel(sensor(() => ({ mode: 'on-demand', current: null, limits: LIMITS })), { apiFetch, push })
    await flush()
    await wrapper.vm.download(FINISHED)
    expect(apiFetch).toHaveBeenCalledWith('/v1/captures/20261216-090000/download')
    expect(global.URL.createObjectURL).toHaveBeenCalledWith(blob)
    expect(wrapper.vm.error).toBeNull()
    wrapper.vm.analyze(FINISHED)
    expect(push).toHaveBeenCalledWith({ path: '/analyze', query: { capture: '20261216-090000' } })
    wrapper.destroy()
  })
})
