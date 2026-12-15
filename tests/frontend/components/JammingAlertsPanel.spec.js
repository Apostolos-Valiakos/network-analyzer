/** components/monitoring/JammingAlertsPanel.vue and utils/jammingAlerts.js:
 *  loading, live batches, per-session state and the chart option. */
import { shallowMount } from '@vue/test-utils'
import JammingAlertsPanel from '~/components/monitoring/JammingAlertsPanel.vue'
import {
  isJamming,
  jammingChartOption,
  mergeAlerts,
  mergeState,
} from '~/utils/jammingAlerts'

const row = (over = {}) => ({
  session_id: 'xtrust-gnb-01',
  timestamp: 100,
  timestamp_iso: '1970-01-01T00:01:40.000Z',
  event: 'status',
  jamming_class: 'without',
  confidence: 0,
  jammed_slot_ratio: 0,
  received_at: 100,
  ...over,
})

const flush = () => new Promise((resolve) => setTimeout(resolve))

function mountPanel(json) {
  return shallowMount(JammingAlertsPanel, {
    propsData: { startTime: 10, endTime: 20 },
    mocks: { $api: { json, url: (p) => `http://api${p}` }, $apiFetch: jest.fn() },
    stubs: ['v-card', 'v-btn', 'v-icon', 'v-alert', 'v-row', 'v-col', 'v-chip', 'v-data-table'],
  })
}

describe('JammingAlertsPanel', () => {
  test('loads alerts for the timeframe and the state on mount', async () => {
    const json = jest.fn().mockResolvedValueOnce([row()]).mockResolvedValueOnce([row()])
    const wrapper = mountPanel(json)
    await flush()
    expect(json.mock.calls[0][0]).toBe('/v1/alerts?start_time=10&end_time=20&limit=5000')
    expect(json.mock.calls[1][0]).toBe('/v1/alerts/state')
    expect(wrapper.vm.alerts).toHaveLength(1)
    expect(wrapper.vm.states).toHaveLength(1)
    expect(wrapper.vm.loading).toBe(false)
  })

  test('shows the error when loading fails', async () => {
    const json = jest.fn().mockRejectedValue(new Error('Could not load jamming alerts'))
    const wrapper = mountPanel(json)
    await flush()
    expect(wrapper.vm.error).toBe('Could not load jamming alerts')
    expect(wrapper.vm.loading).toBe(false)
  })

  test('live batches update the list, the events table and the state', async () => {
    const wrapper = mountPanel(jest.fn().mockResolvedValue([]))
    await flush()
    wrapper.vm.addAlerts([row({ timestamp: 101, event: 'jamming_detected', jamming_class: 'constant' })])
    expect(wrapper.vm.events).toHaveLength(1)
    expect(wrapper.vm.states[0].jamming_class).toBe('constant')
    wrapper.vm.addAlerts([])
    wrapper.vm.addAlerts(null)
    expect(wrapper.vm.alerts).toHaveLength(1)
  })

  test('CSV export failure is shown', async () => {
    const wrapper = mountPanel(jest.fn().mockResolvedValue([]))
    await flush()
    wrapper.vm.$apiFetch.mockResolvedValue({ ok: false, status: 500 })
    await wrapper.vm.downloadCsv()
    expect(wrapper.vm.$apiFetch.mock.calls[0][0]).toBe(
      'http://api/v1/alerts?start_time=10&end_time=20&limit=10000&format=csv')
    expect(wrapper.vm.error).toBe('CSV export failed (500)')
  })
})

describe('utils/jammingAlerts', () => {
  test('"without" is the only non-jamming class', () => {
    expect(isJamming('without')).toBe(false)
    expect(isJamming('sweep')).toBe(true)
    expect(isJamming('something-new')).toBe(true)
  })

  test('mergeAlerts keeps newest first and drops repeats', () => {
    const merged = mergeAlerts([row({ timestamp: 1 })], [row({ timestamp: 2 }), row({ timestamp: 1 })])
    expect(merged.map((a) => a.timestamp)).toEqual([2, 1])
  })

  test('mergeState tracks class changes, the last event and ignores older rows', () => {
    let states = mergeState([], [row({ timestamp: 1 })])
    expect(states[0].class_since).toBe(1)
    expect(states[0].last_event).toBeNull()

    states = mergeState(states, [
      row({ timestamp: 3, jamming_class: 'pilot' }),
      row({ timestamp: 2, event: 'jamming_detected', jamming_class: 'pilot' }),
    ])
    expect(states[0].timestamp).toBe(3)
    expect(states[0].class_since).toBe(2)
    expect(states[0].last_event.event).toBe('jamming_detected')

    states = mergeState(states, [row({ timestamp: 2.5, jamming_class: 'without' })])
    expect(states[0].timestamp).toBe(3)

    states = mergeState(states, [row({ session_id: 'a-gnb', timestamp: 9 })])
    expect(states.map((s) => s.session_id)).toEqual(['a-gnb', 'xtrust-gnb-01'])
  })

  test('chart has ratio, confidence and event markers in time order', () => {
    const option = jammingChartOption([
      row({ timestamp: 2, event: 'jamming_detected', jamming_class: 'constant', jammed_slot_ratio: 1, confidence: 0.95 }),
      row({ timestamp: 1 }),
    ])
    const [ratio, confidence, events] = option.series
    expect(ratio.data.map((p) => p[0])).toEqual([1000, 2000])
    expect(ratio.data[1][1]).toBe(1)
    expect(confidence.data[1][1]).toBe(0.95)
    expect(events.data).toHaveLength(1)
    expect(events.data[0].label.formatter).toBe('Jamming detected: constant')
    const tip = option.tooltip.formatter([{ value: [2000, 1, 'constant', 'xtrust-gnb-01'], marker: '', seriesName: 'Jammed slot ratio' }])
    expect(tip).toContain('class: <b>constant</b>')
    expect(option.tooltip.formatter([])).toBe('')
  })
})
