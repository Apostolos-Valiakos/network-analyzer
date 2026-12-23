/**
 * The Analyze page's full analysis: utils/analysis.js, the subscriber table,
 * the Profile & Scan dialog, the roles table with scan results, and the
 * page's background loading.
 */
import { shallowMount } from '@vue/test-utils'
import AnalyzePage from '~/pages/analyze.vue'
import ProfileScanDialog from '~/components/analyze/ProfileScanDialog.vue'
import KubernetesScanTable from '~/components/analyze/KubernetesScanTable.vue'
import UeSessionsTable from '~/components/analyze/UeSessionsTable.vue'
import SignallingSection from '~/components/analyze/SignallingSection.vue'
import ApplicationsSection from '~/components/analyze/ApplicationsSection.vue'
import FindingsSection from '~/components/analyze/FindingsSection.vue'
import ClusteringSection from '~/components/analyze/ClusteringSection.vue'
import RoleDetailsTable from '~/components/RoleDetailsTable.vue'
import { formatDuration, groupUeSessions, maskIdentifier, scanByIp } from '~/utils/analysis'

const ROLE_DETAILS = {
  '10.16.0.82': { role: 'AMF', confidence: 0.7, reasoning: 'SCTP 38412' },
  '10.16.0.83': { role: 'gNB', confidence: 0.7, reasoning: 'toward AMF' },
  '10.45.0.2': { role: 'UE', confidence: 0.6, reasoning: 'inner IP' },
  '10.16.1.9': { role: 'Unidentified', confidence: 0, reasoning: 'nothing' },
}

const SCAN_JOB = {
  job_id: 'abcdef12-0000',
  status: 'completed',
  profile: 'deep',
  result: {
    summary: { profiled: 4, scanned: 2, responding: 1, open_ports: 1, cves: 1 },
    hosts: [
      { ip: '10.16.0.82', role: 'AMF', scanned: true,
        scan: { state: 'up', hostname: null,
                ports: [{ port: 7777, protocol: 'tcp', service: 'http', version: 'nginx', cves: ['CVE-2023-1'] }] } },
      { ip: '10.16.0.83', role: 'gNB', scanned: true, scan: { state: 'no response', hostname: null, ports: [] } },
      { ip: '10.16.1.9', role: 'Unidentified', scanned: false },
    ],
  },
}

describe('utils/analysis', () => {
  test('identifiers are masked but keep their PLMN and last digits', () => {
    expect(maskIdentifier('999700000000001')).toBe('99970••••••0001')
    expect(maskIdentifier('0x1234')).toBe('••••34')
    expect(maskIdentifier('')).toBe('')
  })

  test('UE records are grouped per subscriber', () => {
    const rows = groupUeSessions([
      { imsi: '001010000000001', guti: '0xaa', frame_number: '12' },
      { imsi: '001010000000001', pdu_session_id: '1', ue_ip_addr_ipv4: '10.45.0.2', frame_number: '9' },
      { guti: '0xbb', frame_number: '40' },
      { ip_src: '1.1.1.1' },
    ])
    expect(rows).toHaveLength(2)
    expect(rows[0]).toMatchObject({ imsi: '001010000000001', gutis: ['0xaa'], pduSessions: ['1'],
                                    ueIps: ['10.45.0.2'], messages: 2, firstFrame: 9 })
    expect(rows[1]).toMatchObject({ imsi: '', gutis: ['0xbb'], messages: 1 })
  })

  test('durations and scan maps', () => {
    expect(formatDuration(0.25)).toBe('250 ms')
    expect(formatDuration(101.1)).toBe('101.1 s')
    expect(formatDuration(3700)).toBe('61 min 40 s')
    expect(Object.keys(scanByIp(SCAN_JOB.result))).toEqual(['10.16.0.82', '10.16.0.83'])
  })
})

describe('UeSessionsTable', () => {
  test('masks identifiers until revealed', async () => {
    const wrapper = shallowMount(UeSessionsTable, {
      propsData: { records: [{ imsi: '999700000000001', frame_number: '1' }] },
    })
    expect(wrapper.vm.show('999700000000001')).toBe('99970••••••0001')
    await wrapper.setData({ revealed: true })
    expect(wrapper.vm.show('999700000000001')).toBe('999700000000001')
  })
})

const SIGNALLING = {
  version: 1,
  totals: { messages: 5, failures: 1, procedures: 2, ues: 1, sbi_requests: 1 },
  messages: [
    { protocol: 'NGAP', message: 'InitialUEMessage', count: 1, failures: 0, first: 10, last: 10 },
    { protocol: 'NAS-5GS', message: 'Registration reject', count: 1, failures: 1, first: 10.5, last: 10.5 },
  ],
  pairs: [{ src: '10.0.0.2', dst: '10.0.0.1', protocol: 'NGAP', count: 2, failures: 0, first: 10, last: 10.5,
            messages: { InitialUEMessage: 1, DownlinkNASTransport: 1 } }],
  sbi: [{ service: 'nudm-sdm', method: 'GET', path: '/nudm-sdm/v2/{supi}/am-data', count: 1, failures: 0,
          statuses: { 200: 1 } }],
  procedure_summary: [{ procedure: 'UE Registration', success: 0, reject: 1, failure: 0, incomplete: 0, unknown: 0 }],
  procedures: [{ procedure: 'UE Registration', start: 10, src: '10.0.0.2', dst: '10.0.0.1', ue: 'UE #1',
                 result: 'reject', duration_ms: 500, cause: 'Illegal UE' }],
  failures: [{ time: 10.5, protocol: 'NAS-5GS', message: 'Registration reject', src: '10.0.0.1', dst: '10.0.0.2',
               cause: 'Illegal UE', ue: 'UE #1' }],
  ues: [{ label: 'UE #1', gnb: '10.0.0.2', amf: '10.0.0.1', ran_ue_ngap_id: '7', imsi: '999700000000001',
          first: 10, last: 10.5, message_count: 2, ciphered_count: 0,
          timeline: [{ time: 10, direction: 'UL', ngap: 'InitialUEMessage', nas: 'Registration request' },
                     { time: 10.5, direction: 'DL', ngap: 'DownlinkNASTransport', nas: 'Registration reject',
                       failure: true }] }],
  truncated: { ues: false, ue_messages: false, failures: false, procedures: false },
}

describe('SignallingSection', () => {
  test('without a report or without signalling it says so', () => {
    expect(shallowMount(SignallingSection).text()).toContain('No signalling report')
    const empty = { ...SIGNALLING, totals: { ...SIGNALLING.totals, messages: 0 } }
    expect(shallowMount(SignallingSection, { propsData: { report: empty } }).text())
      .toContain('No 5G signalling in this capture')
  })

  test('turns the report into table rows', () => {
    const wrapper = shallowMount(SignallingSection, { propsData: { report: SIGNALLING } })
    expect(wrapper.vm.totals.map((t) => t.value)).toEqual([5, 2, 1, 1, 1])
    expect(wrapper.vm.sbiRows[0].statusText).toBe('200 × 1')
    expect(wrapper.vm.pairRows[0].messageList).toEqual([
      { name: 'InitialUEMessage', count: 1 }, { name: 'DownlinkNASTransport', count: 1 },
    ])
    expect(wrapper.vm.resultColor('reject')).toBe('error')
    expect(wrapper.vm.resultColor('unknown')).toBe('warning')
    expect(wrapper.vm.offsetMs(SIGNALLING.ues[0], SIGNALLING.ues[0].timeline[1])).toBe(500)
  })

  test('masks the IMSI until revealed', async () => {
    const wrapper = shallowMount(SignallingSection, { propsData: { report: SIGNALLING } })
    expect(wrapper.vm.show('999700000000001')).toBe('99970••••••0001')
    await wrapper.setData({ revealed: true })
    expect(wrapper.vm.show('999700000000001')).toBe('999700000000001')
  })
})

const APPLICATIONS = {
  version: 1,
  totals: { frames: 10, bytes: 3000, flows: 4, identified_flows: 3, ue_flows: 1, ipv6_frames: 0, other_frames: 0 },
  categories: [{ category: 'Music & audio', flows: 1, packets: 4, bytes: 1800, ue_flows: 0, ue_bytes: 0, ips: 2 }],
  applications: [{ application: 'Spotify', category: 'Music & audio', flows: 1, packets: 4, bytes: 1800, ips: 2,
                   first: 1, last: 2, identified_by: { 'server name': 1 } }],
  ips: [
    { ip: '10.16.0.50', ue: false, role: 'Unidentified', flows: 1, bytes: 1800,
      applications: [{ application: 'Spotify', category: 'Music & audio', flows: 1, bytes: 1800 }] },
    { ip: '10.45.0.7', ue: true, flows: 1, bytes: 400,
      categories: [{ category: 'Video streaming', flows: 1, bytes: 400 }] },
  ],
  flows: [
    { protocol: 'tcp', category: 'Music & audio', client: '10.16.0.50', client_port: 50000, server: '151.101.1.1',
      server_port: 443, application: 'Spotify', bytes: 1800, packets: 4, first: 1, duration_s: 1, identified_by: 'server name' },
    { protocol: 'tcp', category: 'Video streaming', client: '10.45.0.7', client_port: null, ue: true,
      bytes: 400, packets: 1, first: 1, duration_s: 0, identified_by: 'server name', tunnelled: true },
  ],
  truncated: { ips: false, flows: false },
}

describe('ApplicationsSection', () => {
  test('without a report it says so', () => {
    expect(shallowMount(ApplicationsSection).text()).toContain('No applications report')
  })

  test('UE rows show categories and no server', () => {
    const wrapper = shallowMount(ApplicationsSection, { propsData: { report: APPLICATIONS } })
    expect(wrapper.vm.totals.map((t) => t.value)).toEqual([4, '75%', expect.any(String), 1])
    expect(wrapper.vm.applicationRows[0].how).toBe('server name × 1')
    const [pc, ue] = wrapper.vm.ipRows
    expect(pc.top).toBe('Spotify')
    expect(ue.parts).toEqual([{ name: 'Video streaming', category: '', bytes: 400, flows: 1 }])
    const [spotify, ueFlow] = wrapper.vm.flowRows
    expect(spotify.serverText).toBe('151.101.1.1:443')
    expect(ueFlow.serverText).toBe('(UE traffic)')
    expect(ueFlow.application).toBe('—')
    expect(ueFlow.clientText).toBe('10.45.0.7')
  })
})

const FINDINGS = {
  version: 1,
  totals: { findings: 2, by_severity: { high: 1, medium: 1, low: 0 }, by_rule: { imsi_in_clear: 1, sbi_cleartext: 1 } },
  findings: [
    { rule: 'imsi_in_clear', severity: 'high', title: 'IMSI sent in clear (null-scheme SUCI)', explanation: 'x',
      target: { ue: 'UE #1', gnb: '10.0.0.2', amf: '10.0.0.1', imsi: '999700000000001' }, count: 1, first: 1, last: 1,
      evidence: [{ time: 1, message: 'Registration request (null-scheme SUCI)' }] },
    { rule: 'sbi_cleartext', severity: 'medium', title: 'SBI without TLS', explanation: 'y',
      target: { src: '10.0.0.1', dst: '10.0.1.1' }, count: 4, first: 1, last: 2,
      evidence: [{ time: 1, message: 'GET /nudm-sdm/v2/{supi}/am-data' }], details: { '/nudm-sdm/v2/{supi}/am-data': 4 } },
  ],
  truncated: false,
}

describe('FindingsSection', () => {
  test('without a report or without findings it says so', () => {
    expect(shallowMount(FindingsSection).text()).toContain('No security findings for this result')
    const none = { ...FINDINGS, totals: { findings: 0, by_severity: { high: 0, medium: 0, low: 0 }, by_rule: {} }, findings: [] }
    expect(shallowMount(FindingsSection, { propsData: { report: none } }).text()).toContain('none of the rules matched')
  })

  test('names the target and masks the IMSI until revealed', async () => {
    const wrapper = shallowMount(FindingsSection, { propsData: { report: FINDINGS } })
    expect(wrapper.vm.hasIdentifiers).toBe(true)
    const [ue, pair] = FINDINGS.findings
    expect(wrapper.vm.target(ue.target)).toBe('UE #1 (99970••••••0001), gNB 10.0.0.2 → AMF 10.0.0.1')
    expect(wrapper.vm.target(pair.target)).toBe('10.0.0.1 → 10.0.1.1')
    await wrapper.setData({ revealed: true })
    expect(wrapper.vm.target(ue.target)).toContain('(999700000000001)')
  })
})

describe('RoleDetailsTable with scan results and protocols', () => {
  test('adds port and CVE columns, protocol stacks, and a role filter', async () => {
    const wrapper = shallowMount(RoleDetailsTable, {
      propsData: { details: ROLE_DETAILS, scan: scanByIp(SCAN_JOB.result),
                   protocols: { '10.16.0.82': ['sctp'] } },
    })
    const amf = wrapper.vm.items.find((i) => i.ip === '10.16.0.82')
    expect(amf.cveCount).toBe(1)
    expect(amf.protocols).toEqual(['sctp'])
    expect(wrapper.vm.headers.map((h) => h.value)).toEqual(expect.arrayContaining(['ports', 'cves']))
    expect(wrapper.vm.portLabel(amf.scan.ports[0])).toBe('7777/tcp http')
    await wrapper.setData({ roleFilter: 'gNB' })
    expect(wrapper.vm.filteredItems.map((i) => i.ip)).toEqual(['10.16.0.83'])
  })

  test('no scan, no scan columns', () => {
    const wrapper = shallowMount(RoleDetailsTable, { propsData: { details: ROLE_DETAILS } })
    expect(wrapper.vm.headers.map((h) => h.value)).not.toContain('ports')
  })
})

async function flush() {
  for (let i = 0; i < 6; i++) await Promise.resolve()
}

describe('ProfileScanDialog', () => {
  beforeEach(() => jest.useFakeTimers())
  afterEach(() => jest.useRealTimers())

  function mountDialog(json) {
    return shallowMount(ProfileScanDialog, {
      propsData: { value: true, filename: '20261127_latest_full.pcap', roleDetails: ROLE_DETAILS, pollMs: 1000 },
      mocks: { $api: { json } },
    })
  }

  test('every role except Unidentified is offered and preselected', () => {
    const wrapper = mountDialog(jest.fn())
    expect(wrapper.vm.roleOptions.map((o) => o.role)).toEqual(['AMF', 'UE', 'gNB'])
    expect(wrapper.vm.selectedRoles).toEqual(['AMF', 'UE', 'gNB'])
    expect(wrapper.vm.roleOptions.find((o) => o.role === 'UE').hint).toBe('Subscriber devices')
  })

  test('starts the job for this capture and polls until it completes', async () => {
    const json = jest.fn()
      .mockResolvedValueOnce({ job_id: 'j1', status: 'pending' })
      .mockResolvedValueOnce({ job_id: 'j1', status: 'scanning' })
      .mockResolvedValueOnce(SCAN_JOB)
    const wrapper = mountDialog(json)
    await wrapper.setData({ selectedRoles: ['AMF'], profile: 'fast' })
    await wrapper.vm.start()
    const body = JSON.parse(json.mock.calls[0][1].body)
    expect(body).toEqual({ source: 'pcap', pcap_file_path: '20261127_latest_full.pcap',
                           profile: 'fast', roles: ['AMF'], include_k8s: true })
    expect(wrapper.vm.running).toBe(true)
    jest.advanceTimersByTime(1000)
    await flush()
    expect(wrapper.vm.status).toBe('scanning')
    jest.advanceTimersByTime(1000)
    await flush()
    expect(wrapper.emitted().completed[0][0]).toBe(SCAN_JOB)
    expect(json.mock.calls[2][0]).toBe('/v1/profile-scan/j1')
    wrapper.destroy()
  })

  test('a failed job shows its error', async () => {
    const json = jest.fn()
      .mockResolvedValueOnce({ job_id: 'j2', status: 'pending' })
      .mockResolvedValueOnce({ job_id: 'j2', status: 'failed', error: 'The sensor is already running a scan' })
    const wrapper = mountDialog(json)
    await wrapper.vm.start()
    jest.advanceTimersByTime(1000)
    await flush()
    expect(wrapper.vm.statusText).toBe('The sensor is already running a scan')
    expect(wrapper.vm.running).toBe(false)
    wrapper.destroy()
  })

  test('the Kubernetes pods and Services can be left out, and 5g is offered', async () => {
    const json = jest.fn().mockResolvedValueOnce({ job_id: 'j3', status: 'pending' })
    const wrapper = mountDialog(json)
    expect(wrapper.vm.profiles.map((p) => p.value)).toContain('5g')
    await wrapper.setData({ includeK8s: false, profile: '5g' })
    await wrapper.vm.start()
    const body = JSON.parse(json.mock.calls[0][1].body)
    expect(body.include_k8s).toBe(false)
    expect(body.profile).toBe('5g')
    wrapper.destroy()
  })

  test('a refused start is shown', async () => {
    const wrapper = mountDialog(jest.fn().mockRejectedValueOnce(new Error('Another profile-scan job is running')))
    await wrapper.vm.start()
    expect(wrapper.vm.status).toBe('failed')
    expect(wrapper.vm.statusText).toBe('Another profile-scan job is running')
  })
})

describe('ClusteringSection', () => {
  test('groups IPs by cluster with their roles, best cluster first', () => {
    const wrapper = shallowMount(ClusteringSection, {
      propsData: {
        suggested: { best_k: 2, cluster_hierarchy: [{ cluster: 0, score: 1 }, { cluster: 1, score: 3 }] },
        clusters: [{ ip: '10.16.0.82', cluster: 0, anomaly: false },
                   { ip: '10.16.0.83', cluster: 1, anomaly: true }],
        roleDetails: ROLE_DETAILS,
      },
    })
    expect(wrapper.vm.groups.map((g) => g.cluster)).toEqual([1, 0])
    expect(wrapper.vm.groups[0].members[0]).toEqual({ ip: '10.16.0.83', anomaly: true, role: 'gNB' })
  })
})

describe('Analyze page', () => {
  beforeEach(() => localStorage.clear())

  const UPLOAD = {
    filename: '20261127_latest_full.pcap',
    analysis: { total_packets: 27479, graph: { nodes: [], links: [] } },
    roles: { '10.16.0.82': 'AMF' },
    role_details: ROLE_DETAILS,
    ue_sessions: [{ imsi: '999700000000001', frame_number: '3' }],
    privacy_records: [],
    summary: { packets: 27479, bytes: 77298813, duration_seconds: 101.1, first_ts: 1795600000,
               last_ts: 1795600101, ip_addresses: 96, top_protocols: [{ protocol: 'TLS', packets: 5315 }] },
  }

  function mountPage(json) {
    return shallowMount(AnalyzePage, { mocks: { $api: { json, url: (p) => p }, $apiFetch: jest.fn() } })
  }

  test('the upload fills the page and the rest loads in the background', async () => {
    const json = jest.fn((path) => {
      if (path === '/automated-analysis') return Promise.resolve(UPLOAD)
      if (path.startsWith('/analyze-saved-pcap/')) return Promise.resolve({ analysis: { ip_protocols: { '10.16.0.82': ['sctp'] } } })
      if (path.startsWith('/suggested_clusters')) return Promise.resolve({ best_k: 3, modularity_scores: [] })
      if (path === '/clustering') return Promise.resolve({ clusters: [{ ip: '10.16.0.82', cluster: 0 }] })
      return Promise.reject(new Error(`unexpected ${path}`))
    })
    const wrapper = mountPage(json)
    await wrapper.setData({ file: new File(['x'], 'latest_full.pcap') })
    await wrapper.vm.runFullAnalysis()
    await new Promise((r) => setTimeout(r, 0))
    expect(wrapper.vm.scannableCount).toBe(3)
    expect(wrapper.vm.ipProtocols).toEqual({ '10.16.0.82': ['sctp'] })
    expect(wrapper.vm.clusters).toHaveLength(1)
    const clusteringCall = json.mock.calls.find((c) => c[0] === '/clustering')
    expect(JSON.parse(clusteringCall[1].body).clusters).toBe(3)
    const metrics = Object.fromEntries(wrapper.vm.summaryMetrics.map((m) => [m.label, m.value]))
    expect(metrics).toMatchObject({ Packets: 27479, 'IP addresses': 96, 'With a role': '3 / 4', Subscribers: 1 })
    expect(JSON.parse(localStorage.getItem('analyze:latest')).clusters).toHaveLength(1)
  })

  test('?capture=<id> analyses a sensor capture instead of loading the cache', async () => {
    localStorage.setItem('analyze:latest', JSON.stringify({ filename: 'old.pcap', analysis: { total_packets: 1 } }))
    const json = jest.fn((path) => {
      if (path === '/v1/captures/20261216-101500/analyze') return Promise.resolve(UPLOAD)
      if (path.startsWith('/analyze-saved-pcap/')) return Promise.resolve({ analysis: { ip_protocols: {} } })
      if (path.startsWith('/suggested_clusters')) return Promise.resolve({ best_k: 2, modularity_scores: [] })
      if (path === '/clustering') return Promise.resolve({ clusters: [] })
      return Promise.reject(new Error(`unexpected ${path}`))
    })
    const replace = jest.fn()
    const wrapper = shallowMount(AnalyzePage, {
      mocks: { $api: { json, url: (p) => p }, $apiFetch: jest.fn(),
               $route: { query: { capture: '20261216-101500' } }, $router: { replace } },
    })
    await new Promise((r) => setTimeout(r, 0))
    expect(json.mock.calls[0]).toEqual(['/v1/captures/20261216-101500/analyze', { method: 'POST' }, 'Analysis failed'])
    expect(wrapper.vm.filename).toBe(UPLOAD.filename)
    expect(wrapper.vm.loadedFromCache).toBe(false)
    expect(replace).toHaveBeenCalledWith({ query: {} })
  })

  test('the signalling report comes from the upload response', async () => {
    const json = jest.fn((path) => {
      if (path === '/automated-analysis') return Promise.resolve({ ...UPLOAD, signalling: SIGNALLING, applications: APPLICATIONS, findings: FINDINGS })
      return Promise.reject(new Error('not needed'))
    })
    const wrapper = mountPage(json)
    expect(wrapper.vm.signalling).toBeNull()
    await wrapper.setData({ file: new File(['x'], 'latest_full.pcap') })
    await wrapper.vm.runFullAnalysis()
    expect(wrapper.vm.signalling).toBe(SIGNALLING)
    expect(wrapper.findComponent(SignallingSection).props('report')).toBe(SIGNALLING)
    expect(wrapper.findComponent(ApplicationsSection).props('report')).toBe(APPLICATIONS)
    expect(wrapper.findComponent(FindingsSection).props('report')).toBe(FINDINGS)
  })

  test('the section index counts each section, findings by severity', async () => {
    const json = jest.fn((path) => {
      if (path === '/automated-analysis') return Promise.resolve({ ...UPLOAD, signalling: SIGNALLING, applications: APPLICATIONS, findings: FINDINGS })
      return Promise.reject(new Error('not needed'))
    })
    const wrapper = mountPage(json)
    await wrapper.setData({ file: new File(['x'], 'latest_full.pcap') })
    await wrapper.vm.runFullAnalysis()
    const index = Object.fromEntries(wrapper.vm.sectionIndex.map((s) => [s.ref, s]))
    expect(index.roles.label).toBe('Roles 3')
    expect(index.findings).toMatchObject({ label: 'Findings: 1 high, 1 medium', color: 'error' })
    expect(index.signalling.label).toBe('Signalling: 5 messages')
    expect(index.applications.label).toBe('Applications: 4 flows')
    expect(index.subscribers.label).toBe('Subscribers 1')
    // Findings come right after roles.
    expect(wrapper.vm.sectionIndex.map((s) => s.ref).slice(0, 2)).toEqual(['roles', 'findings'])
  })

  test('the section index copes with results that lack the reports', async () => {
    const json = jest.fn((path) => {
      if (path === '/automated-analysis') return Promise.resolve(UPLOAD)
      return Promise.reject(new Error('not needed'))
    })
    const wrapper = mountPage(json)
    await wrapper.setData({ file: new File(['x'], 'latest_full.pcap') })
    await wrapper.vm.runFullAnalysis()
    const labels = wrapper.vm.sectionIndex.map((s) => s.label)
    expect(labels).toContain('Findings')
    expect(labels).toContain('Signalling')
    expect(labels).toContain('Applications')
  })

  test('a failing background section does not hide the rest', async () => {
    const json = jest.fn((path) => {
      if (path === '/automated-analysis') return Promise.resolve(UPLOAD)
      if (path.startsWith('/analyze-saved-pcap/')) return Promise.reject(new Error('Could not load the protocol stacks'))
      return Promise.reject(new Error('Clustering failed'))
    })
    const wrapper = mountPage(json)
    await wrapper.setData({ file: new File(['x'], 'latest_full.pcap') })
    await wrapper.vm.runFullAnalysis()
    await new Promise((r) => setTimeout(r, 0))
    expect(wrapper.vm.error).toBeNull()
    expect(wrapper.vm.protocolsError).toBe('Could not load the protocol stacks')
    expect(wrapper.vm.clusteringError).toBe('Clustering failed')
    expect(wrapper.vm.roleDetails).toBe(ROLE_DETAILS)
  })

  test('cached results do not re-run clustering (it is stored in History each time)', async () => {
    localStorage.setItem('analyze:latest', JSON.stringify({
      filename: 'f.pcap', analysis: UPLOAD.analysis, response: UPLOAD,
      ipProtocols: { '10.16.0.82': ['sctp'] }, clusters: [], suggested: {},
    }))
    const json = jest.fn()
    const wrapper = mountPage(json)
    expect(wrapper.vm.loadedFromCache).toBe(true)
    expect(json).not.toHaveBeenCalled()
  })

  test('results cached by an older version show role names', () => {
    localStorage.setItem('analyze:latest', JSON.stringify({
      filename: 'f.pcap', analysis: UPLOAD.analysis, response: { roles: { '10.0.0.1': 'AMF' } },
      ipProtocols: { x: [] },
    }))
    const wrapper = mountPage(jest.fn())
    expect(wrapper.vm.roleDetails).toEqual({ '10.0.0.1': { role: 'AMF', confidence: null, reasoning: '' } })
  })

  test('a completed scan is merged and cached', () => {
    const wrapper = mountPage(jest.fn())
    wrapper.setData({ analysis: UPLOAD.analysis, response: UPLOAD, filename: UPLOAD.filename })
    wrapper.vm.onScanCompleted(SCAN_JOB)
    expect(Object.keys(wrapper.vm.scanResults)).toEqual(['10.16.0.82', '10.16.0.83'])
    expect(JSON.parse(localStorage.getItem('analyze:latest')).scanJob.job_id).toBe('abcdef12-0000')
  })
})

describe('KubernetesScanTable', () => {
  test('one row per pod or Service with its ports and CVEs', () => {
    const wrapper = shallowMount(KubernetesScanTable, {
      propsData: {
        items: [
          { ip: '10.96.0.10', kind: 'service', namespace: 'kube-system', name: 'kube-dns',
            scan: { state: 'up', hostname: null,
                    ports: [{ port: 53, protocol: 'tcp', state: 'open', service: 'domain', cves: ['CVE-2024-1'] }] } },
          { ip: '10.244.0.50', kind: 'pod', namespace: 'team-5g', name: 'smf-1', workload: 'smf',
            workload_kind: 'Deployment', scan: { state: 'no response', hostname: null, ports: [] } },
        ],
      },
    })
    const rows = wrapper.vm.rows
    expect(rows.map((r) => [r.ip, r.kind, r.state])).toEqual([
      ['10.96.0.10', 'service', 'up'], ['10.244.0.50', 'pod', 'no response']])
    expect(rows[0].cves).toEqual(['CVE-2024-1'])
    expect(rows[1].workload).toBe('smf')
    expect(wrapper.vm.portLabel({ port: 2152, protocol: 'udp', state: 'open|filtered', service: 'gtp-u' }))
      .toBe('2152/udp gtp-u (open|filtered)')
    expect(wrapper.vm.portLabel(rows[0].ports[0])).toBe('53/tcp domain')
  })
})
