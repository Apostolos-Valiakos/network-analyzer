/**
 * Components added or reshaped by the UI review: StatusStrip, PageHeader,
 * the Overview page, the Live capture connection card, and CapturePanel
 * reporting its status to the page.
 */
import { shallowMount } from '@vue/test-utils'
import StatusStrip from '~/components/StatusStrip.vue'
import PageHeader from '~/components/PageHeader.vue'
import ConnectionCard from '~/components/realtime/ConnectionCard.vue'
import OverviewPage from '~/pages/index.vue'

const flush = () => new Promise((resolve) => setTimeout(resolve))

function api(routes) {
  return {
    json: jest.fn((path) => {
      const key = Object.keys(routes).find((k) => path.startsWith(k))
      if (!key) return Promise.reject(new Error(`unexpected ${path}`))
      const value = routes[key]
      return value instanceof Error ? Promise.reject(value) : Promise.resolve(value)
    }),
  }
}

describe('StatusStrip', () => {
  afterEach(() => jest.useRealTimers())

  it('fetches capture status, roles and jamming when no status is passed', async () => {
    const $api = api({
      '/v1/captures/status': { mode: 'on-demand', current: null },
      '/v1/network/roles/latest': [],
      '/v1/alerts/state': [],
    })
    const wrapper = shallowMount(StatusStrip, { mocks: { $api } })
    await flush()
    expect($api.json.mock.calls.map((c) => c[0]).sort()).toEqual(
      ['/v1/alerts/state', '/v1/captures/status', '/v1/network/roles/latest?format=json'])
    expect(wrapper.vm.tiles.map((t) => t.title)).toEqual(
      ['Not capturing', 'No roles yet', 'No jamming alerts received'])
    wrapper.destroy()
  })

  it('uses the page\'s capture status instead of fetching it', async () => {
    const $api = api({ '/v1/network/roles/latest': [], '/v1/alerts/state': [] })
    const wrapper = shallowMount(StatusStrip, {
      mocks: { $api },
      propsData: { captureStatus: { mode: 'continuous', current: null } },
    })
    await flush()
    expect($api.json.mock.calls.map((c) => c[0])).not.toContain('/v1/captures/status')
    expect(wrapper.vm.tiles[0].title).toBe('Capturing continuously')
    wrapper.destroy()
  })

  it('a failed request shows on its own tile only', async () => {
    const $api = api({
      '/v1/captures/status': { mode: 'on-demand', current: null },
      '/v1/network/roles/latest': new Error('Could not load the latest roles'),
      '/v1/alerts/state': [],
    })
    const wrapper = shallowMount(StatusStrip, { mocks: { $api } })
    await flush()
    expect(wrapper.vm.tiles[1]).toMatchObject({ tone: 'unknown', detail: 'Could not load the latest roles' })
    expect(wrapper.vm.tiles[0].tone).toBe('idle')
    wrapper.destroy()
  })

  it('linked tiles are buttons that report which one was chosen', async () => {
    const $api = api({ '/v1/captures/status': null, '/v1/network/roles/latest': [], '/v1/alerts/state': [] })
    const wrapper = shallowMount(StatusStrip, { mocks: { $api }, propsData: { linked: true } })
    await flush()
    const buttons = wrapper.findAll('button.status-tile')
    expect(buttons).toHaveLength(3)
    await buttons.at(2).trigger('click')
    expect(wrapper.emitted('select')[0]).toEqual(['jamming'])
    wrapper.destroy()
  })

  it('polls again and stops when destroyed', async () => {
    jest.useFakeTimers()
    const $api = api({ '/v1/captures/status': null, '/v1/network/roles/latest': [], '/v1/alerts/state': [] })
    const wrapper = shallowMount(StatusStrip, { mocks: { $api } })
    await Promise.resolve(); await Promise.resolve(); await Promise.resolve()
    const calls = $api.json.mock.calls.length
    wrapper.destroy()
    jest.advanceTimersByTime(60000)
    expect($api.json.mock.calls.length).toBe(calls)
  })
})

describe('PageHeader', () => {
  it('shows title, description and breadcrumb', () => {
    const wrapper = shallowMount(PageHeader, {
      propsData: { title: 'Clustering', description: 'Group IPs.', crumbs: [{ text: 'History', to: '/history' }, { text: 'a.pcap' }] },
      stubs: { 'router-link': { template: '<a><slot /></a>' }, 'v-spacer': true },
    })
    expect(wrapper.find('h1').text()).toBe('Clustering')
    expect(wrapper.text()).toContain('Group IPs.')
    expect(wrapper.find('nav').text().replace(/\s*\/\s*/g, '/')).toBe('History/a.pcap')
  })
})

describe('ConnectionCard', () => {
  it('folds the address under Connection settings', async () => {
    const wrapper = shallowMount(ConnectionCard, {
      propsData: { connected: false, url: 'ws://sensor:5002' },
      stubs: { 'v-btn': { template: '<button @click="$emit(\'click\')"><slot /></button>' } },
    })
    expect(wrapper.text()).toContain("Not connected to the sensor's live feed")
    expect(wrapper.vm.showSettings).toBe(false)
    await wrapper.findAll('button').at(0).trigger('click')
    expect(wrapper.vm.showSettings).toBe(true)
    await wrapper.findAll('button').at(1).trigger('click')
    expect(wrapper.emitted('connect')).toHaveLength(1)
    await wrapper.setProps({ connected: true })
    expect(wrapper.text()).toContain("Connected to the sensor's live feed")
  })
})

describe('Overview page', () => {
  function mountOverview($api, isAdmin = false) {
    return shallowMount(OverviewPage, {
      mocks: { $api, $store: { state: { auth: { username: 'alice', isAdmin } } }, $router: { push: jest.fn() } },
    })
  }

  it('lists the newest analyses from both history lists', async () => {
    const $api = api({
      '/v1/history/pcaps': [{ id: 1, filename: 'a.pcap', upload_time: '2026-12-16T10:00:00', has_result: true, source: 'upload',
                              findings_by_severity: { high: 0, medium: 2, low: 0 } }],
      '/v1/history/generated': [{ id: 2, filename: 'g.pcap', upload_time: '2026-12-16T11:00:00', has_result: true, source: 'generated' }],
    })
    const wrapper = mountOverview($api)
    await flush()
    expect(wrapper.vm.loading).toBe(false)
    expect(wrapper.vm.recent.map((r) => r.id)).toEqual([2, 1])
    expect(wrapper.vm.recent[1].findings).toEqual({ label: '2 medium', color: 'warning' })
    expect(wrapper.vm.historyLink(wrapper.vm.recent[0])).toEqual({ path: '/history', query: { tab: 'generated' } })
  })

  it('says what went wrong when the lists cannot be loaded', async () => {
    const $api = api({ '/v1/history/pcaps': new Error('Could not load your analyses'), '/v1/history/generated': [] })
    const wrapper = mountOverview($api)
    await flush()
    expect(wrapper.vm.error).toBe('Could not load your analyses')
    expect(wrapper.vm.recent).toEqual([])
  })
})
