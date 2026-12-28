const assert = require('node:assert/strict')
const { readFileSync } = require('node:fs')
const { join } = require('node:path')
const { test } = require('node:test')
const vm = require('node:vm')

const load = (file, globals) => {
  const context = vm.createContext({ URL, Date, Set, Promise, AbortSignal, ...globals })
  vm.runInContext(readFileSync(join(__dirname, file), 'utf8'), context)
  return context
}
const event = () => ({ addListener() {} })

test('SMS sync sends only eligible sessions to fixed DAST tabs and never persists values', async () => {
  const saved = [], messages = [], queries = []
  const valid = { name: 'sigen_system_session', value: 'fake-private-value', domain: 'sms.sigenergy.com', secure: true, httpOnly: true }
  let cookies = [valid, { ...valid, name: 'sigen_system_session_oidc_state' }, { ...valid, domain: 'sms.sigenergy.com.evil.invalid' }, { ...valid, httpOnly: false }]
  const context = load('background.js', { chrome: {
    runtime: { onInstalled: event(), onStartup: event(), onMessage: event(), getURL: path => `chrome-extension://test/${path}` },
    alarms: { onAlarm: event(), create() {} },
    cookies: { onChanged: event(), getAll: async ({ url }) => { assert.equal(url, 'https://sms.sigenergy.com/'); return cookies } },
    tabs: { query: async ({ url }) => { queries.push(url); return [{ id: 1 }] }, sendMessage: async (_id, message, options) => {
      assert.equal(options.frameId, 0); messages.push(message); return { ok: true, message: 'synced' }
    } },
    storage: { local: { set: async status => saved.push(status) } }
  } })
  await vm.runInContext("queueSMSSync('manual')", context)
  assert.deepEqual(queries, ['http://127.0.0.1:8787/*', 'https://sec-dast.sigenergy.com/*'])
  assert.equal(messages.length, 2)
  assert.equal(messages[0].session.cookies.length, 1)
  assert.equal(messages[0].session.cookies[0].value, valid.value)
  assert.ok(!JSON.stringify(saved).includes(valid.value))
  cookies = []
  await vm.runInContext("queueSMSSync('cookie-removed')", context)
  assert.equal(messages[2].session, null)
  assert.equal(messages[3].session, null)
})

test('DAST bridge requires admin and CSRF, and clears the session after logout', async () => {
  let listener, role = 'admin'
  const calls = []
  load('dast-session.js', {
    location: { origin: 'https://sec-dast.sigenergy.com' },
    chrome: { runtime: { id: 'test', onMessage: { addListener(fn) { listener = fn } } } },
    fetch: async (path, options) => {
      calls.push({ path, options })
      if (path === '/api/auth/me') return { ok: true, json: async () => ({ authenticated: true, user: { role }, csrf_token: 'fake-csrf' }) }
      return { ok: true, json: async () => ({ configured: options.method === 'POST', matched: 1 }) }
    }
  })
  const session = { cookies: [{ name: 'sigen_system_session', value: 'fake-private-value' }], project_key: 'CSI' }
  const invoke = data => new Promise(resolve => { assert.equal(listener({ type: 'SYNC_DAST_SMS_SESSION', session: data }, { id: 'test' }, resolve), true) })
  assert.equal((await invoke(session)).ok, true)
  assert.equal(calls[1].options.headers['X-ARTEX-CSRF'], 'fake-csrf')
  assert.equal(calls[1].options.credentials, 'same-origin')
  assert.equal(calls[1].options.redirect, 'error')
  assert.equal(calls[1].path, '/api/sms/session')
  await invoke(null)
  assert.equal(calls[3].options.method, 'DELETE')
  role = 'developer'
  assert.equal((await invoke(session)).ok, false)
  assert.equal(calls.length, 5)
  assert.equal(listener({ type: 'SYNC_DAST_SMS_SESSION', session }, { id: 'other' }, () => {}), false)
  assert.equal(listener({ type: 'SYNC_DAST_SMS_SESSION', session }, { id: 'test', tab: { id: 1 } }, () => {}), false)
  assert.equal(calls.length, 5)
})
