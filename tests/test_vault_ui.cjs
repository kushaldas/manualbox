/*
 * Browser integration tests against the production Vue bundle.
 * The fake IPC boundary never touches real vaults, credentials or drivers.
 * From the repository root, install Playwright outside the app dependencies.
 *
 *   corepack pnpm install --frozen-lockfile
 *   corepack pnpm build
 *   tools=$(mktemp -d)
 *   echo '{}' > "$tools/package.json"
 *   corepack pnpm --dir "$tools" add playwright
 *   corepack pnpm --dir "$tools" exec playwright install chromium
 *   NODE_PATH="$tools/node_modules" node --test tests/test_vault_ui.cjs
 */
const { test, before, after } = require('node:test')
const assert = require('node:assert/strict')
const { chromium } = require('playwright')

let browser
let server

before(async () => {
	const { preview } = await import('vite')
	server = await preview({ preview: { host: '127.0.0.1', port: 0 } })
	browser = await chromium.launch({ channel: process.env.PLAYWRIGHT_CHANNEL })
})

after(async () => {
	await browser?.close()
	if (server) {
		await new Promise((resolve, reject) => {
			server.httpServer.close((err) => (err ? reject(err) : resolve()))
		})
	}
})

// Runs inside a fresh browser page. Keep the fixture in the same camelCase
// shape as get_app_info. In particular, mount commands don't return a path.
function mockIpc(bootstrapLogs) {
	const handlers = {}
	const first = {
		id: 'personal',
		name: 'Personal',
		vaultPath: '/home/user/.manualbox',
		mountPath: '/home/user/secured',
		mountMode: 'directory',
		defaultTtlSecs: 30,
		trapMutations: true,
		status: 'missing',
		authMode: null,
		mounted: false,
		busy: false,
		error: null
	}
	const info = {
		suggestedVaultRoot: '/home/user/.manualbox-vaults',
		defaultMountMode: 'directory',
		defaultMountPath: '/home/user/secured',
		availableDrives: [],
		version: 'test',
		platform: 'linux',
		prereqs: { available: true },
		logs: bootstrapLogs || [],
		vaults: [first]
	}
	const foreignLock = {
		kind: 'foreignHostLock',
		hostname: 'other-host',
		pid: 123,
		startedAt: '09:42'
	}
	const calls = []
	window.fixture = { info, calls, handlers, delayRefresh: Boolean(bootstrapLogs) }
	window.__TAURI_INTERNALS__ = {
		transformCallback: (fn) => fn,
		invoke: async (command, args = {}) => {
			const vault = info.vaults.find((v) => v.id === args.vaultId)
			calls.push({ command, args })
			switch (command) {
				case 'get_pending_prompt':
					return {
						id: 1,
						vaultName: 'Work',
						operation: 'rename',
						processName: 'cat',
						pid: 42,
						exePath: '/bin/cat',
						displayPath: '/old/' + 'folder/'.repeat(24) + 'report',
						targetPath: '/new/report',
						queueLen: 1,
						defaultTtlSecs: 30
					}
				case 'respond_access_prompt':
					return
				case 'plugin:event|listen':
					handlers[args.event] = args.handler
					return
				case 'get_app_info': {
					const snapshot = structuredClone(info)
					if (window.fixture.delayRefresh) {
						window.fixture.delayRefresh = false
						await new Promise((resolve) => {
							window.fixture.release = resolve
						})
					}
					return snapshot
				}
				case 'generate_new_key':
					return 'fake-generated-key'
				case 'inspect_vault_path':
					if (args.path === '/slow') {
						await new Promise((resolve) => {
							window.fixture.release = resolve
						})
					}
					return { status: args.path === '/work' ? 'mbx1' : 'missing' }
				case 'add_vault':
					info.vaults.push({
						...first,
						...args,
						id: 'work',
						status: 'mbx1',
						authMode: 'passphrase',
						mounted: false
					})
					return 'work'
				case 'create_and_mount_vault':
					Object.assign(vault, { status: 'mbx2', mounted: true, authMode: args.authMode })
					break
				case 'mount_vault':
					if (!args.forceTakeover) throw foreignLock
					Object.assign(vault, { status: 'mbx2', mounted: true })
					break
				case 'change_vault_secret':
					if (!args.forceTakeover) throw foreignLock
					vault.authMode = args.newAuthMode
					if (window.fixture.failSync) {
						vault.credentialRecovery = 'The new credential is installed, but directory sync failed.'
						throw vault.credentialRecovery
					}
					break
				case 'retry_credential_change':
					if (window.fixture.failSync) throw vault.credentialRecovery
					vault.credentialRecovery = null
					return 'The new vault credential is active.'
				case 'update_vault':
					Object.assign(vault, args)
					break
				case 'remove_vault':
					info.vaults.splice(info.vaults.indexOf(vault), 1)
					break
				case 'unmount_vault':
					throw 'Unable to save. Keep this vault mounted.'
				case 'unmount_all_vaults':
					for (const v of info.vaults) v.mounted = false
					break
				default:
					throw new Error('Unexpected IPC command ' + command)
			}
			handlers['mount-state-changed']({ payload: { vaultId: args.vaultId } })
		}
	}
}

async function openPage(t, width, height, route, bootstrapLogs) {
	const page = await browser.newPage({ viewport: { width, height } })
	const errors = []
	page.on('pageerror', (err) => errors.push(err))
	t.after(async () => {
		await page.close()
		assert.deepEqual(errors, [])
	})
	page.setDefaultTimeout(5000)
	await page.addInitScript(mockIpc, bootstrapLogs)
	await page.goto(server.resolvedUrls.local[0] + route)
	const button = (name) => page.getByRole('button', { name, exact: true })
	const click = (name) => button(name).click()
	return { page, button, click }
}

async function openWorkspace(t, width = 1040, height = 680) {
	const { page, button, click } = await openPage(t, width, height, '')
	await page.getByLabel('New passphrase', { exact: true }).fill('test-passphrase')
	await page.getByLabel('Confirm passphrase', { exact: true }).fill('test-passphrase')
	await click('Create & Mount')
	await button('Unmount').waitFor()
	return { page, button, click }
}

async function assertFocused(locator) {
	await locator.waitFor()
	assert(await locator.evaluate((element) => element === document.activeElement))
}

function description(locator) {
	return locator.evaluate((element) =>
		element.ariaDescribedByElements.map((item) => item.textContent).join(' ')
	)
}

test('keyboard users can identify, reveal and validate each credential independently', async (t) => {
	const { page, button } = await openPage(t, 840, 540, '')
	await assertFocused(page.getByRole('heading', { level: 1, name: 'Personal' }))
	const field = page.getByLabel('New passphrase', { exact: true })
	const confirm = page.getByLabel('Confirm passphrase', { exact: true })
	const reveal = button('Show value for New passphrase')
	await field.fill('short')
	assert.equal(await field.getAttribute('aria-invalid'), 'true')
	assert.match(await description(field), /Use at least 8 characters/)
	await page.keyboard.press('Tab')
	await assertFocused(reveal)
	await page.keyboard.press('Space')
	assert.equal(await reveal.getAttribute('aria-pressed'), 'true')
	assert.equal(await field.getAttribute('type'), 'text')
	assert.equal(await confirm.getAttribute('type'), 'password')
	await page.keyboard.press('Tab')
	await assertFocused(confirm)
	assert.equal(await field.getAttribute('type'), 'password')
	assert.equal(await reveal.getAttribute('aria-pressed'), 'false')
	await field.fill('test-passphrase')
	await confirm.fill('mismatch')
	assert.equal(await confirm.getAttribute('aria-invalid'), 'true')
	assert.match(await description(confirm), /Passphrases do not match/)
	assert(await button('Create & Mount').isDisabled())
	await confirm.fill('test-passphrase')
	assert(await button('Create & Mount').isEnabled())
})

test('Windows mount choices and path checks are exposed by name and state', async (t) => {
	const { page, button, click } = await openPage(t, 1040, 680, '')
	await button('Add Vault').waitFor()
	await page.evaluate(() => {
		Object.assign(window.fixture.info, {
			platform: 'windows', defaultMountMode: 'driveLetter', availableDrives: ['M:', 'N:']
		})
		window.fixture.handlers['mount-state-changed']()
	})
	await button('Add Vault').press('Enter')
	const dialog = page.getByRole('dialog', { name: 'Add Vault' })
	await assertFocused(dialog.getByRole('textbox', { name: 'Vault name' }))
	assert.equal(await button('Drive Letter').getAttribute('aria-pressed'), 'true')
	await dialog.getByRole('combobox', { name: 'Mount Target' }).selectOption('N:')
	await click('Folder')
	assert.equal(await button('Folder').getAttribute('aria-pressed'), 'true')
	assert.equal(await button('Drive Letter').getAttribute('aria-pressed'), 'false')
	await dialog.getByRole('textbox', { name: 'Mount Target' }).fill('C:\\Mount')
	const storage = dialog.getByRole('textbox', { name: 'Vault directory' })
	await storage.fill('/work')
	await dialog.getByRole('status').filter({ hasText: 'Choose a new or empty directory' }).waitFor()
	assert.equal(await storage.getAttribute('aria-invalid'), 'true')
	assert.match(await description(storage), /Choose a new or empty directory/)
	await page.keyboard.press('Escape')
	await dialog.waitFor({ state: 'detached' })
	await assertFocused(button('Add Vault'))
})

test('activity merges events before and after the initial snapshot exactly once', async (t) => {
	const entry = { timestamp: '09:44', level: 'info', vaultId: 'personal', vaultName: 'Personal' }
	const history = [
		{ ...entry, id: 1, message: 'Started' },
		{ ...entry, id: 2, message: 'Saved' }
	]
	const { page } = await openPage(t, 1040, 680, '', history)
	await page.waitForFunction(() => !!window.fixture.release)
	await page.evaluate(() => {
		const { info, handlers, release } = window.fixture
		const saved = info.logs[1]
		// Two distinct saves in the same second, only one in the snapshot.
		handlers['log-entry']({ payload: saved })
		handlers['log-entry']({ payload: { ...saved, id: 3 } })
		release()
	})
	const messages = page.getByRole('log').locator('.log-line > span:last-child')
	await messages.first().waitFor()
	assert.deepEqual(await messages.allTextContents(), ['Started', 'Saved', 'Saved'])
	await page.evaluate(() => {
		const { info, handlers } = window.fixture
		handlers['log-entry']({ payload: info.logs[0] })
		handlers['log-entry']({ payload: { ...info.logs[0], id: 4, message: 'Finished' } })
	})
	assert.deepEqual(await messages.allTextContents(), ['Started', 'Saved', 'Saved', 'Finished'])
})

test('live settings, generated-key confirmation and removal at minimum size', async (t) => {
	const { page, button, click } = await openWorkspace(t, 840, 540)
	await click('Settings')
	assert(await button('Remove from List').isDisabled())
	assert(await page.locator('#mount-path-input').isDisabled())
	await page.getByRole('spinbutton').fill('86401')
	assert.equal(await page.getByRole('spinbutton').getAttribute('aria-invalid'), 'true')
	assert(await button('Save Settings').isDisabled())
	await page.getByRole('spinbutton').fill('600')
	await page.getByRole('checkbox').uncheck()
	assert.match(await description(page.getByRole('checkbox')), /without asking/)
	await click('Save Settings')
	await page.getByText('reads only', { exact: true }).waitFor()
	assert.equal(await page.evaluate(() => window.fixture.info.vaults[0].defaultTtlSecs), 600)

	await click('Unmount All')
	await click('Change Passphrase / Key')
	const current = page.getByLabel('Current passphrase', { exact: true })
	await assertFocused(current)
	await current.fill('test-passphrase')
	await click('Generated Key')
	assert(await button('Save Change').isDisabled())
	await page.getByRole('checkbox').check()
	await click('Regenerate')
	assert(await button('Save Change').isDisabled())
	await page.getByRole('checkbox').check()
	await click('Save Change')
	await click('Take Over Lock')
	await page.getByLabel('Vault key', { exact: true }).waitFor()

	await click('Settings')
	await click('Remove from List')
	await page.getByRole('dialog', { name: 'Remove from List?' }).waitFor()
	await assertFocused(button('Cancel'))
	assert.match(await description(button('Remove from List')), /Personal/)
	await page.keyboard.press('Enter')
	await assertFocused(button('Remove from List'))
	await click('Remove from List')
	await click('Remove from List')
	await assertFocused(page.getByRole('heading', { name: 'No vaults' }))
})

test('credential recovery survives hidden forms and retries without secrets', async (t) => {
	const { page, button, click } = await openWorkspace(t)
	await click('Unmount All')
	await page.evaluate(() => { window.fixture.failSync = true })
	await click('Change Passphrase / Key')
	await page.locator('#current-secret').fill('test-passphrase')
	await page.locator('#new-passphrase').fill('replacement-passphrase')
	await page.locator('#confirm-passphrase').fill('replacement-passphrase')
	await click('Save Change')
	await click('Take Over Lock')
	await page.getByText(/new credential is installed/).waitFor()
	assert.equal(await page.locator('#current-secret').count(), 0)
	assert(!(await button('Unlock & Mount').isVisible()))
	assert(!(await button('Change Passphrase / Key').isVisible()))
	assert(await button('Settings').isDisabled())
	await click('Retry Credential Recovery')
	await page.evaluate(() => window.fixture.handlers['clear-secrets']())
	await page.getByText(/keeping the vault locked/).waitFor()
	await page.evaluate(() => { window.fixture.failSync = false })
	await click('Retry Credential Recovery')
	await page.getByText('The new vault credential is active.').waitFor()
	assert(await button('Unlock & Mount').isVisible())
	assert.equal(await page.locator('#secret-input').inputValue(), '')
	assert.deepEqual(
		await page.evaluate(() => window.fixture.calls
			.filter((c) => c.command === 'retry_credential_change').map((c) => c.args)),
		[{ vaultId: 'personal' }, { vaultId: 'personal' }]
	)
})

test('prompt keyboard controls cannot approve when selecting duration, scope or Deny', async (t) => {
	const { page, button } = await openPage(t, 560, 390, '#/prompt')
	const decisions = () =>
		page.evaluate(() =>
			window.fixture.calls.filter((c) => c.command === 'respond_access_prompt').map((c) => c.args)
		)
	await page.getByText('To /new/report').waitFor()
	await assertFocused(page.getByRole('heading', { name: 'Rename request for vault Work' }))
	await page.keyboard.press('Enter')
	await page.keyboard.press('Tab')
	await assertFocused(page.getByRole('region', { name: 'Request details' }))
	assert.deepEqual(await decisions(), [])
	for (const label of ['Duration', 'Scope']) {
		const select = page.getByRole('combobox', { name: label, exact: true })
		await select.press('Enter')
		await select.press('Enter')
		assert.deepEqual(await decisions(), [])
	}
	await button('Deny (Esc)').press('Enter')
	assert.deepEqual(await decisions(), [{ id: 1, allow: false, ttlSecs: null, scope: null }])

	await page.reload()
	await button('Allow').press('Escape')
	assert.deepEqual(await decisions(), [{ id: 1, allow: false, ttlSecs: null, scope: null }])

	await page.reload()
	await page.getByRole('combobox', { name: 'Duration' }).selectOption({ label: '10 minutes' })
	await page.getByRole('combobox', { name: 'Scope' }).selectOption('vaultProcess')
	assert.match(await description(button('Allow')), /throughout this vault/)
	const bounds = await button('Allow').boundingBox()
	assert(bounds.y + bounds.height <= 390)
	await button('Allow').press('Enter')
	assert.deepEqual(await decisions(), [{ id: 1, allow: true, ttlSecs: 600, scope: 'vaultProcess' }])
})

test('stale path inspections, scoped takeover, dual mount and activity filtering', async (t) => {
	const { page, button, click } = await openWorkspace(t)
	await click('Add Vault')
	await page.getByLabel('Vault name').fill('Work')
	await click('Existing vault')
	await page.locator('#storage-path').fill('/slow')
	await page.waitForFunction(() => !!window.fixture.release)
	await page.locator('#storage-path').fill('/work')
	await page.getByText(/MBX1 file ·/).waitFor()
	await page.evaluate(() => window.fixture.release())
	await page.getByRole('dialog').getByRole('button', { name: 'Add Vault' }).click()
	await assertFocused(page.getByRole('heading', { name: 'Work', exact: true }))
	await page.locator('#secret-input').fill('work-passphrase')
	await click('Unlock & Mount')
	await button('Take Over Lock').waitFor()
	await assertFocused(button('Cancel'))
	assert.match(await description(button('Take Over Lock')), /other-host/)

	const nav = page.getByRole('navigation', { name: 'Vaults' })
	await nav.getByRole('button', { name: /Personal/ }).press('Enter')
	await assertFocused(page.getByRole('heading', { name: 'Personal' }))
	await nav.getByRole('button', { name: /Work/ }).press('Enter')
	await assertFocused(page.getByRole('heading', { name: 'Work', exact: true }))
	assert.equal(await page.locator('#secret-input').inputValue(), '')
	assert(!(await button('Take Over Lock').isVisible()))
	await page.locator('#secret-input').fill('work-passphrase')
	await click('Unlock & Mount')
	await click('Take Over Lock')
	await page.getByText('2 of 2 mounted').waitFor()
	assert.deepEqual(
		await page.evaluate(() =>
			window.fixture.calls
				.filter((c) => c.command === 'mount_vault')
				.map((c) => [c.args.vaultId, c.args.forceTakeover])
		),
		[
			['work', false],
			['work', false],
			['work', true]
		]
	)

	await page.evaluate(() => {
		const { info, handlers } = window.fixture
		for (const [index, v] of info.vaults.entries()) {
			handlers['log-entry']({
				payload: {
					id: index + 1,
					timestamp: '09:44',
					level: 'success',
					vaultId: v.id,
					vaultName: v.name,
					message: 'Mounted ' + v.name
				}
			})
		}
	})
	await click('Selected vault')
	await page.getByRole('log', { name: 'Activity for Work' }).waitFor()
	assert(!(await page.getByText('Mounted Personal', { exact: true }).isVisible()))
	assert(await page.getByText('Mounted Work', { exact: true }).isVisible())
	await click('All vaults')
	assert(await page.getByText('Mounted Personal', { exact: true }).isVisible())
	await click('Unmount All')
	await page.getByText('0 of 2 mounted').waitFor()
})

test('tray changes invalidate credentials and stale refreshes cannot revive an old mount', async (t) => {
	const { page, button, click } = await openWorkspace(t)
	await click('Unmount')
	await page.getByText('Unable to save. Keep this vault mounted.').waitFor()
	await click('Change Passphrase / Key')
	await page.locator('#current-secret').fill('previous-secret')

	await page.evaluate(() => window.fixture.handlers['clear-secrets']())
	await page.getByRole('dialog').waitFor({ state: 'detached' })
	await click('Change Passphrase / Key')
	assert.equal(await page.locator('#current-secret').inputValue(), '')
	await page.locator('#current-secret').fill('previous-secret')

	// Hold a snapshot of the mounted vault, then simulate a tray unmount
	// followed by a missing volume. The original snapshot arrives last.
	await page.evaluate(() => {
		window.fixture.delayRefresh = true
		window.fixture.handlers['mount-state-changed']({ payload: { vaultId: 'personal' } })
	})
	await page.waitForFunction(() => !!window.fixture.release)
	await page.evaluate(() => {
		const { info, handlers } = window.fixture
		Object.assign(info.vaults[0], { mounted: false, status: 'unavailable' })
		handlers['mount-state-changed']({ payload: { vaultId: 'personal' } })
	})
	await button('Refresh Vault').waitFor()
	await page.evaluate(() => window.fixture.release())
	assert(!(await page.getByRole('dialog').isVisible()))
	assert(!(await button('Create & Mount').isVisible()))
	assert(await button('Refresh Vault').isVisible())

	await page.evaluate(() => {
		window.fixture.info.vaults[0].status = 'mbx2'
	})
	await click('Refresh Vault')
	await click('Change Passphrase / Key')
	assert.equal(await page.locator('#current-secret').inputValue(), '')
})
