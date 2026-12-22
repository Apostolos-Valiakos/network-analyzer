/**
 * Lifecycle tests for the monitoring dashboard: charts are created when they
 * appear, and everything is released when the page is left.
 */
import { shallowMount } from '@vue/test-utils'
import * as echarts from 'echarts'
import { io } from 'socket.io-client'
import EChart from '~/components/monitoring/EChart.vue'
import MonitoringCharts from '~/components/monitoring/MonitoringCharts.vue'
import ContinuousMonitoring from '~/pages/continuous_monitoring.vue'

jest.mock('echarts', () => ({ init: jest.fn() }))
jest.mock('socket.io-client', () => ({ io: jest.fn() }))

const chartInstance = () => ({ setOption: jest.fn(), resize: jest.fn(), dispose: jest.fn() })
const flow = { ts: 100, 'id.orig_h': 'a', 'id.resp_h': 'b', proto: 'tcp', conn_state: 'SF', orig_bytes: 1, resp_bytes: 1 }

describe('EChart', () => {
  let chart

  beforeEach(() => {
    chart = chartInstance()
    echarts.init.mockReset().mockReturnValue(chart)
  })

  const mountChart = (props = {}) =>
    shallowMount(EChart, { propsData: { chartId: 'c', height: 100, option: { a: 1 }, ...props } })

  it('creates the chart and draws as soon as it is mounted', () => {
    const wrapper = mountChart()
    expect(echarts.init).toHaveBeenCalledWith(wrapper.element)
    expect(chart.setOption).toHaveBeenCalledWith({ a: 1 }, false)
    expect(wrapper.attributes('id')).toBe('c')
  })

  it('redraws when the option changes', async () => {
    const wrapper = mountChart()
    await wrapper.setProps({ option: { a: 2 } })
    expect(chart.setOption).toHaveBeenLastCalledWith({ a: 2 }, false)
  })

  it('can replace the option instead of merging', () => {
    mountChart({ replace: true })
    expect(chart.setOption).toHaveBeenCalledWith({ a: 1 }, true)
  })

  it('follows window resizes until destroyed, then disposes the chart', () => {
    const wrapper = mountChart()
    window.dispatchEvent(new Event('resize'))
    expect(chart.resize).toHaveBeenCalledTimes(1)
    wrapper.destroy()
    expect(chart.dispose).toHaveBeenCalledTimes(1)
    window.dispatchEvent(new Event('resize'))
    expect(chart.resize).toHaveBeenCalledTimes(1)
  })
})

describe('MonitoringCharts topology refresh', () => {
  beforeEach(() => jest.useFakeTimers())
  afterEach(() => jest.useRealTimers())

  const mountCharts = (live) =>
    shallowMount(MonitoringCharts, { propsData: { stats: [flow], live }, stubs: ['v-row', 'v-col', 'v-card'] })

  it('has the topology ready immediately', () => {
    const { conversations } = mountCharts(true).vm
    expect(conversations.series[0].links).toHaveLength(1)
  })

  it('takes new flows on the 60 s timer, not with each batch', async () => {
    const wrapper = mountCharts(true)
    const initial = wrapper.vm.conversations
    await wrapper.setProps({ stats: [flow, { ...flow, 'id.orig_h': 'c' }] })
    expect(wrapper.vm.conversations).toBe(initial)
    jest.advanceTimersByTime(60000)
    expect(wrapper.vm.conversations.series[0].links).toHaveLength(2)
  })

  it('does not refresh outside live mode', async () => {
    const wrapper = mountCharts(false)
    const initial = wrapper.vm.conversations
    await wrapper.setProps({ stats: [flow, { ...flow, 'id.orig_h': 'c' }] })
    jest.advanceTimersByTime(60000)
    expect(wrapper.vm.conversations).toBe(initial)
  })

  it('stops the timer when destroyed', () => {
    const wrapper = mountCharts(true)
    wrapper.destroy()
    expect(jest.getTimerCount()).toBe(0)
  })
})

describe('continuous_monitoring page', () => {
  let socket
  let handlers

  beforeEach(() => {
    handlers = {}
    socket = { on: jest.fn((name, fn) => { handlers[name] = fn }), disconnect: jest.fn() }
    io.mockReset().mockReturnValue(socket)
  })

  function mountPage(body = [flow], baseUrl = 'http://api') {
    return shallowMount(ContinuousMonitoring, {
      mocks: {
        $apiFetch: jest.fn(),
        $api: {
          baseUrl,
          url: (p) => `http://api${p}`,
          json: jest.fn().mockResolvedValue(body),
        },
      },
      stubs: ['v-container', 'v-snackbar', 'v-row', 'v-col', 'v-card', 'v-icon', 'v-text-field', 'v-switch', 'v-btn'],
    })
  }

  it('connects to the configured backend and loads statistics', async () => {
    const wrapper = mountPage()
    await new Promise((resolve) => setTimeout(resolve))
    expect(io.mock.calls[0][0]).toBe('http://api')
    expect(wrapper.vm.$api.json.mock.calls[0][0]).toMatch(/^\/v1\/network\/statistics\?start_time=/)
    expect(wrapper.vm.stats).toEqual([flow])
    expect(wrapper.vm.loading).toBe(false)
  })

  it('keeps the Socket.IO path at the root when the backend has its own address', () => {
    mountPage()
    expect(io.mock.calls[0][1].path).toBe('/socket.io')
  })

  it('reaches Socket.IO under the API path when the backend is behind /api', () => {
    mountPage([flow], 'https://penm.example/api/')
    expect(io.mock.calls[0][0]).toBe('https://penm.example')
    expect(io.mock.calls[0][1].path).toBe('/api/socket.io')
  })

  it('disconnects the live feed when the page is left', () => {
    const wrapper = mountPage()
    wrapper.destroy()
    expect(socket.disconnect).toHaveBeenCalledTimes(1)
  })

  it('adds live flows only in live mode', async () => {
    const wrapper = mountPage([])
    await new Promise((resolve) => setTimeout(resolve))
    handlers.new_network_data([flow])
    expect(wrapper.vm.stats).toHaveLength(1)
    await wrapper.setData({ range: '1h' })
    handlers.new_network_data([flow])
    expect(wrapper.vm.stats).toHaveLength(1)
  })

  it('hands live jamming alerts to the panel only in live mode', async () => {
    const wrapper = mountPage([])
    await new Promise((resolve) => setTimeout(resolve))
    const addAlerts = jest.fn()
    wrapper.vm.$refs.jammingPanel.addAlerts = addAlerts
    handlers.jamming_alert([{ session_id: 'g' }])
    expect(addAlerts).toHaveBeenCalledWith([{ session_id: 'g' }])
    await wrapper.setData({ range: '1h' })
    handlers.jamming_alert([{ session_id: 'g' }])
    expect(addAlerts).toHaveBeenCalledTimes(1)
  })

  it('Apply reloads the statistics and the jamming panel', async () => {
    const wrapper = mountPage([])
    await new Promise((resolve) => setTimeout(resolve))
    const load = jest.fn()
    wrapper.vm.$refs.jammingPanel.load = load
    wrapper.vm.apply()
    expect(load).toHaveBeenCalledTimes(1)
    expect(wrapper.vm.$api.json).toHaveBeenCalledTimes(2)
  })

  it('a preset range ends now and loads at once', async () => {
    const wrapper = mountPage([])
    await new Promise((resolve) => setTimeout(resolve))
    wrapper.vm.$api.json.mockClear()
    const before = Date.now()
    wrapper.vm.pickRange('6h')
    expect(wrapper.vm.range).toBe('6h')
    expect(wrapper.vm.isLive).toBe(false)
    const span = wrapper.vm.endTimestamp - wrapper.vm.startTimestamp
    expect(span).toBe(6 * 3600)
    expect(wrapper.vm.endTimestamp * 1000).toBeGreaterThan(before - 60000)
    expect(wrapper.vm.$api.json).toHaveBeenCalledTimes(1)
  })

  it('Custom waits for Show', async () => {
    const wrapper = mountPage([])
    await new Promise((resolve) => setTimeout(resolve))
    wrapper.vm.$api.json.mockClear()
    wrapper.vm.selectRange('custom')
    expect(wrapper.vm.$api.json).not.toHaveBeenCalled()
  })

  it('explains an empty range from the capture status', async () => {
    const wrapper = mountPage([])
    await new Promise((resolve) => setTimeout(resolve))
    expect(wrapper.vm.empty.text).toBe('No flows were recorded in this range.')

    wrapper.vm.onCaptureStatus({ mode: 'on-demand', current: null })
    expect(wrapper.vm.empty.text).toMatch(/isn't capturing/)
    expect(wrapper.vm.empty.showCaptures).toBe(true)

    wrapper.vm.onCaptureStatus({ mode: 'on-demand', current: { id: 'c1', ends_at: 1 } })
    expect(wrapper.vm.empty.text).toMatch(/is capturing/)
    expect(wrapper.vm.empty.showCaptures).toBe(false)

    wrapper.vm.onCaptureStatus({ mode: 'continuous', current: null })
    expect(wrapper.vm.capturing).toBe(true)

    wrapper.vm.onCaptureError('Sensor unreachable')
    expect(wrapper.vm.empty.text).toMatch(/isn't answering/)
  })

  it('shows an error when statistics cannot be loaded', async () => {
    const wrapper = mountPage()
    wrapper.vm.$api.json.mockRejectedValue(new Error('Request failed (500)'))
    await wrapper.vm.fetchStatistics()
    expect(wrapper.vm.snackbarText).toBe('Could not load stats.')
    expect(wrapper.vm.snackbarType).toBe('error')
  })
})
