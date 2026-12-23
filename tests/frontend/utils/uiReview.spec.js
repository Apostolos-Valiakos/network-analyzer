/**
 * Helpers behind the UI review changes: role grouping (utils/roles.js), the
 * status strip (utils/status.js) and the Overview list (utils/overview.js).
 */

import { planeGroupKey, planeLabelFromGroupKey, rolePlane } from '~/utils/roles'
import { captureTile, formatAge, jammingTile, rolesTile, ROLES_STALE_SECONDS } from '~/utils/status'
import { findingsSummary, formatWhen, recentAnalyses } from '~/utils/overview'

describe('rolePlane', () => {
  it.each([
    ['AMF', 'core'], ['SMF', 'core'], ['PFCP_NODE', 'core'], ['SGW', 'core'],
    ['gNB', 'ran'], ['gNB_CU', 'ran'], ['gNB_DU', 'ran'], ['eNB', 'ran'], ['E2_NODE', 'ran'],
    ['NEAR_RT_RIC', 'ric'], ['E2T', 'ric'],
    ['UE', 'ue'], ['External/DN', 'dn'],
    ['OPEN5GS_INFRA', 'infra'], ['INFRA_REDIS', 'infra'],
    ['Unidentified', 'unidentified'], [undefined, 'unidentified'], ['', 'unidentified'],
    ['SOMETHING_NEW', 'other'], ['amf', 'core'],
  ])('%s is %s', (role, plane) => {
    expect(rolePlane(role)).toBe(plane)
  })

  it('group keys sort in plane order and map back to labels', () => {
    const keys = ['Unidentified', 'UE', 'gNB', 'AMF', 'NEAR_RT_RIC'].map(planeGroupKey).sort()
    expect(keys.map(planeLabelFromGroupKey)).toEqual(
      ['Core network', 'Radio access', 'RIC', 'UEs', 'Unidentified'])
  })
})

describe('formatAge', () => {
  it.each([[5, '5 s ago'], [59, '59 s ago'], [90, '2 min ago'], [3600, '1 h ago'], [3 * 86400, '3 days ago'], [-4, '0 s ago']])(
    '%s s is "%s"', (s, text) => {
      expect(formatAge(s)).toBe(text)
    })
})

describe('captureTile', () => {
  const now = 1000000

  it('reports an unreachable sensor', () => {
    expect(captureTile(null, now, 'Sensor down')).toMatchObject({ tone: 'unknown', title: 'Sensor unreachable' })
    expect(captureTile(null, now, 'Sensor down').detail).toMatch(/Check that the sensor is running/)
    expect(captureTile(null, now, '').tone).toBe('unknown')
  })

  it('an error wins over an older status', () => {
    expect(captureTile({ mode: 'on-demand', current: null }, now, 'timeout').tone).toBe('unknown')
  })

  it('idle, continuous and running captures', () => {
    expect(captureTile({ mode: 'on-demand', current: null }, now)).toMatchObject({ tone: 'idle', title: 'Not capturing' })
    expect(captureTile({ mode: 'continuous', current: { id: 'x' } }, now)).toMatchObject({ tone: 'ok', title: 'Capturing continuously' })
    expect(captureTile({ mode: 'on-demand', current: { id: 'c7', name: 'Test run', ends_at: now + 23 * 60 } }, now))
      .toMatchObject({ tone: 'ok', title: 'Capturing', detail: 'Test run, 23 min left' })
    expect(captureTile({ mode: 'on-demand', current: { id: 'c7', ends_at: now - 5 } }, now).detail).toBe('capture c7, 0 min left')
  })
})

describe('rolesTile', () => {
  const now = 2000000
  const row = (ip, role, ts = now - 42) => ({ ts, 'id.orig_h': ip, role })

  it('no snapshot yet', () => {
    expect(rolesTile([], now)).toMatchObject({ tone: 'idle', title: 'No roles yet' })
    expect(rolesTile(null, now).tone).toBe('idle')
  })

  it('counts IPs and unidentified ones, with the age', () => {
    const tile = rolesTile([row('a', 'AMF'), row('b', 'Unidentified'), row('c', 'gNB')], now)
    expect(tile).toEqual({ tone: 'ok', title: 'Roles 42 s ago', detail: '3 IPs, 1 unidentified' })
    expect(rolesTile([row('a', 'AMF')], now).detail).toBe('1 IPs')
  })

  it('old snapshots are not shown as healthy', () => {
    const tile = rolesTile([row('a', 'AMF', now - ROLES_STALE_SECONDS - 1)], now)
    expect(tile.tone).toBe('idle')
  })

  it('an error is shown as such', () => {
    expect(rolesTile(null, now, 'boom')).toMatchObject({ tone: 'unknown', detail: 'boom' })
  })
})

describe('jammingTile', () => {
  it('no alerts ever received', () => {
    expect(jammingTile([])).toMatchObject({ tone: 'idle', title: 'No jamming alerts received' })
  })

  it('jamming in one or more sessions', () => {
    const states = [
      { session_id: '3', jamming_class: 'narrowband', timestamp: 1700000000, class_since: 1699999000 },
      { session_id: '4', jamming_class: 'wideband', timestamp: 1700000000 },
      { session_id: '5', jamming_class: 'without', timestamp: 1700000000 },
    ]
    const tile = jammingTile(states)
    expect(tile.tone).toBe('alert')
    expect(tile.title).toBe('Jamming detected')
    expect(tile.detail).toMatch(/^Session 3 and 1 more, since /)
  })

  it('all sessions clear', () => {
    const tile = jammingTile([{ session_id: '3', jamming_class: 'without', timestamp: 1700000000 }])
    expect(tile).toMatchObject({ tone: 'ok', title: 'No jamming' })
    expect(tile.detail).toMatch(/^Last report /)
  })

  it('an error is shown as such', () => {
    expect(jammingTile(null, 'nope')).toMatchObject({ tone: 'unknown', detail: 'nope' })
  })
})

describe('findingsSummary', () => {
  it('labels and colours by the most severe', () => {
    expect(findingsSummary({ high: 1, medium: 2, low: 0 })).toEqual({ label: '1 high, 2 medium', color: 'error' })
    expect(findingsSummary({ high: 0, medium: 2, low: 1 })).toEqual({ label: '2 medium, 1 low', color: 'warning' })
    expect(findingsSummary({ high: 0, medium: 0, low: 3 })).toEqual({ label: '3 low', color: undefined })
    expect(findingsSummary({ high: 0, medium: 0, low: 0 })).toEqual({ label: 'None', color: undefined })
  })

  it('unknown without counts', () => {
    expect(findingsSummary(undefined)).toBeNull()
    expect(findingsSummary(null)).toBeNull()
  })
})

describe('formatWhen', () => {
  const now = new Date(2026, 11, 16, 18, 0)

  it('today, yesterday and older', () => {
    const today = new Date(2026, 11, 16, 9, 30)
    expect(formatWhen(today.toISOString(), now)).toMatch(/^Today /)
    const yesterday = new Date(2026, 11, 15, 9, 30)
    expect(formatWhen(yesterday.toISOString(), now)).toMatch(/^Yesterday /)
    const older = new Date(2026, 10, 2, 9, 30)
    expect(formatWhen(older.toISOString(), now)).toMatch(/2026/)
  })

  it('reads the API\'s naive UTC strings as UTC', () => {
    const utc = new Date(Date.UTC(2026, 11, 16, 12, 0))
    const naive = utc.toISOString().replace('Z', '').replace(/\.\d+$/, '')
    expect(formatWhen(naive, now)).toBe(formatWhen(utc.toISOString(), now))
  })

  it('a missing or bad time', () => {
    expect(formatWhen(null, now)).toBe('—')
    expect(formatWhen('not a date', now)).toBe('—')
  })
})

describe('recentAnalyses', () => {
  const now = new Date(2026, 11, 16, 18, 0)
  const row = (id, time, extra = {}) => ({
    id, filename: `${id}.pcap`, original_filename: `${id}-orig.pcap`, upload_time: time, has_result: true, source: 'upload', ...extra,
  })

  it('merges both lists, newest first, analysed only, at most five', () => {
    const uploads = [row('a', '2026-12-16T10:00:00'), row('b', '2026-12-14T10:00:00'), row('x', '2026-12-16T11:00:00', { has_result: false })]
    const generated = [row('g', '2026-12-16T12:00:00', { source: 'generated', original_filename: null })]
    const out = recentAnalyses(uploads, generated, now)
    expect(out.map((r) => r.id)).toEqual(['g', 'a', 'b'])
    expect(out[0].name).toBe('g.pcap')
    expect(out[1].name).toBe('a-orig.pcap')
    const many = Array.from({ length: 8 }, (_, i) => row(`r${i}`, `2026-12-1${i}T10:00:00`))
    expect(recentAnalyses(many, [], now)).toHaveLength(5)
  })

  it('carries the findings summary', () => {
    const out = recentAnalyses([row('a', '2026-12-16T10:00:00', { findings_by_severity: { high: 1, medium: 0, low: 0 } })], [], now)
    expect(out[0].findings).toEqual({ label: '1 high', color: 'error' })
    expect(recentAnalyses([row('b', '2026-12-16T10:00:00')], [], now)[0].findings).toBeNull()
  })

  it('copes with missing lists', () => {
    expect(recentAnalyses(undefined, null, now)).toEqual([])
  })
})
