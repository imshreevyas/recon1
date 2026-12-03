const fs = require('fs');
const path = require('path');
const { test, expect } = require('@playwright/test');

const screenshots = path.resolve(__dirname, '..', '..', 'test-results', 'screenshots');
fs.mkdirSync(screenshots, { recursive: true });

test.beforeEach(async ({ request }) => {
  const response = await request.post('/api/workspace/reset', { data: { confirmation: 'RESET WORKSPACE' } });
  expect(response.ok()).toBeTruthy();
});

async function capture(page, filename) {
  await page.screenshot({ path: path.join(screenshots, filename), fullPage: true });
}

async function createProject(page, { name = 'Synthetic project', domain = 'example.test' } = {}) {
  await page.getByRole('button', { name: /New Target/i }).click();
  await expect(page.locator('#targetWizard')).toBeVisible();
  await page.locator('#wizardName').fill(name);
  await page.locator('#wizardProgramUrl').fill('https://program.example.test/policy');
  await capture(page, '02-new-target-wizard.png');
  await page.locator('#wizardNext').click();
  await page.locator('#wizardScopeValue').fill(domain);
  await page.locator('#wizardNext').click();
  await page.locator('#wizardReviewConfirm').check();
  await page.locator('#wizardSave').click();
  await expect(page.locator('#targetWizard')).toBeHidden();
  await expect(page.locator('#consoleTarget')).toContainText(name);
}

async function addAndConfirmScope(page, value) {
  if (!(await page.locator('#scopeManagerDialog').isVisible())) {
    await page.getByRole('button', { name: 'Manage Scopes', exact: true }).click();
  }
  await page.locator('#scopeManagerDialog').getByRole('button', { name: /Add scope/i }).click();
  await page.locator('#scopeValue').fill(value);
  await page.locator('#scopeDialog .scopeform .btn').click();
  const row = page.locator('#scopeManagerList').getByRole('listitem').filter({ hasText: value });
  await expect(row).toContainText('Needs review');
  await row.getByRole('button', { name: 'Confirm', exact: true }).click();
  await expect(row).toContainText('Confirmed');
}

async function startScopeValueSave(page, value) {
  if (!(await page.locator('#scopeManagerDialog').isVisible())) {
    await page.getByRole('button', { name: 'Manage Scopes', exact: true }).click();
  }
  await page.locator('#scopeManagerDialog').getByRole('button', { name: /Add scope/i }).click();
  await page.locator('#scopeValue').fill(value);
  await page.locator('#scopeDialog .scopeform .btn').evaluate(button => button.click());
}

async function targetOptionValue(page, name) {
  return page.locator('#consoleTarget option').filter({ hasText: name }).getAttribute('value');
}

async function configurePreparationMock(page, discovered) {
  let targetId = '';
  await page.route('**/api/scan/prepare', async route => {
    targetId = route.request().postDataJSON().target_id;
    await new Promise(resolve => setTimeout(resolve, 350));
    await route.fulfill({ json: { id: 'prep-synthetic-1', state: 'queued' } });
  });
  let preparationPoll = 0;
  await page.route(/\/api\/scan\/prepare\/job\?id=/, async route => {
    preparationPoll += 1;
    if (preparationPoll === 1) {
      await route.fulfill({ json: { id: 'prep-synthetic-1', kind: 'prepare', state: 'running', operation: 'Synthetic passive discovery is running.', events: [{ module: 'discovery', status: 'running', detail: 'Synthetic fixture' }] } });
      return;
    }
    await route.fulfill({ json: {
      id: 'prep-synthetic-1', kind: 'prepare', state: 'awaiting_review',
      result: {
        target_id: targetId, scan_type: 'target', preparation_id: 'prep-synthetic-1',
        counts: { discovered: discovered.length, authorized: 1, program_excluded: 0, explicitly_excluded: 0, outside_selected_scope: discovered.length - 1, unverified: 0, active_hosts: 1 },
        discovered_hosts: discovered, authorized_hosts: ['example.test'], excluded_candidates: discovered.slice(1),
        scopes: [{ id: 'synthetic-scope', type: 'root_domain', value: 'example.test' }],
        candidate_states: Object.fromEntries(discovered.map((host, index) => [host, index === 0 ? 'AUTHORIZED' : 'OUTSIDE_SELECTED_SCOPE'])),
        active_requests: { 'DNS resolution': 1, 'HTTP probes': 1 }, discoveries: {},
      },
      events: [{ module: 'discovery', status: 'completed', detail: `${discovered.length} synthetic candidates` }],
    } });
  });
}

test('empty workspace, target wizard, scope management, program import, and inventory', async ({ page }) => {
  page.on('dialog', dialog => dialog.accept());
  await page.goto('/');
  await expect(page.getByText('WORKSPACE READY')).toBeVisible();
  await expect(page.locator('#consoleTarget')).toContainText('No targets');
  await capture(page, '01-empty-workspace.png');
  await createProject(page);
  await page.getByRole('button', { name: 'Targets', exact: true }).click();
  await expect(page.locator('#targets')).toBeVisible();
  await expect(page.locator('#targetListFull')).toContainText('Synthetic project');
  await capture(page, '03-target-inventory.png');

  await page.getByRole('button', { name: 'Console', exact: true }).click();
  await page.getByRole('button', { name: 'Manage Scopes', exact: true }).click();
  await expect(page.locator('#scopeManagerDialog')).toBeVisible();
  await capture(page, '04-manage-scopes.png');
  await page.locator('#scopeManagerDialog').getByRole('button', { name: /Add scope/i }).click();
  await page.locator('#scopeValue').fill('api.example.test');
  await capture(page, '05-add-scope.png');
  await page.route(/\/api\/targets\/[a-f0-9]{12}\/scopes$/, async route => {
    await new Promise(resolve => setTimeout(resolve, 350));
    const response = await route.fetch();
    await route.fulfill({ response });
  });
  const saveScopeButton = page.locator('#scopeDialog .scopeform .btn');
  await saveScopeButton.evaluate(button => button.click());
  await expect(saveScopeButton).toBeDisabled();
  await expect(saveScopeButton).toContainText('Saving scope');
  await expect(page.locator('#scopeManagerList')).toContainText('Needs review');
  await page.locator('#scopeManagerSearch').fill('api.example.test');
  await expect(page.locator('#scopeManagerList').getByRole('listitem')).toHaveCount(1);
  let row = page.locator('#scopeManagerList').getByRole('listitem').filter({ hasText: 'api.example.test' });
  await row.getByRole('button', { name: 'Edit', exact: true }).click();
  await page.locator('#scopeValue').fill('api-v2.example.test');
  await page.locator('#scopeDialog .scopeform .btn').click();
  await page.getByRole('button', { name: 'Manage Scopes', exact: true }).click();
  await page.locator('#scopeManagerSearch').fill('');
  await expect(page.locator('#scopeManagerList')).toContainText('api-v2.example.test');
  await expect(page.locator('#scopeManagerList')).toContainText('Needs review');
  row = page.locator('#scopeManagerList').getByRole('listitem').filter({ hasText: 'api-v2.example.test' });
  await row.getByRole('button', { name: 'Delete', exact: true }).click();
  await expect(page.locator('#scopeManagerList')).not.toContainText('api-v2.example.test');
  await page.locator('#scopeManagerDialog').getByRole('button', { name: /Add scope/i }).click();
  await page.locator('#scopeValue').fill('excluded.example.test');
  await page.locator('#scopeExcluded').check();
  await page.locator('#scopeDialog .scopeform .btn').click();
  await expect(page.locator('#scopeManagerList')).toContainText('Program excluded');
  const scopeState = await page.request.get('/api/state');
  const scopeBody = await scopeState.json();
  const excludedScope = scopeBody.targets[0].scopes.find(scope => scope.value === 'excluded.example.test');
  expect(excludedScope).toMatchObject({ value: 'excluded.example.test', excluded: true, authorization_status: 'excluded' });

  await page.locator('#scopeManagerDialog').getByRole('button', { name: /Import scope/i }).click();
  await expect(page.locator('#scopeDialog')).toBeVisible();
  let programImportCalls = 0;
  await page.route('**/api/program-import', async route => {
    programImportCalls += 1;
    if (programImportCalls > 1) {
      await route.fulfill({ status: 502, contentType: 'application/json', body: JSON.stringify({ error: 'Synthetic importer unavailable' }) });
      return;
    }
    await new Promise(resolve => setTimeout(resolve, 350));
    await route.fulfill({ json: { program: {
      program_url: 'https://program.example.test/policy', program_name: 'Synthetic Program', status: 'review_required',
      extracted_at: '2026-12-04T00:00:00Z', notes: 'Synthetic policy fixture.', policy_text: 'Only example.test is in scope.',
      in_scope_candidates: ['candidate.example.test'], out_of_scope_candidates: ['excluded.invalid'],
    } } });
  });
  await page.locator('#programUrl').fill('https://program.example.test/policy');
  await capture(page, '06-import-scopes.png');
  await page.locator('#importButton').evaluate(button => button.click());
  await expect(page.locator('#importButton')).toBeDisabled();
  await expect(page.locator('#importResult')).toContainText('Fetching the supplied public page');
  await expect(page.locator('#importResult')).toContainText('candidate.example.test');
  await expect(page.locator('#importResult')).toContainText('unverified');
  await expect(page.locator('#importResult .candidate-in')).not.toBeChecked();
  await page.locator('#importButton').click();
  await expect(page.locator('#importResult')).toContainText('Import failed: Synthetic importer unavailable');
  await expect(page.locator('#importButton')).toBeEnabled();
  expect(programImportCalls).toBe(2);
});

test('switching projects invalidates a delayed workspace refresh', async ({ page }) => {
  page.on('dialog', dialog => dialog.accept());
  await page.goto('/');
  await expect(page.getByText('WORKSPACE READY')).toBeVisible();
  await createProject(page, { name: 'Refresh source', domain: 'source.example.test' });
  const sourceId = await targetOptionValue(page, 'Refresh source');
  await createProject(page, { name: 'Refresh destination', domain: 'destination.example.test' });
  const destinationId = await targetOptionValue(page, 'Refresh destination');
  await page.locator('#consoleTarget').selectOption(sourceId);

  let releaseRefresh;
  let signalRefreshCaptured;
  const capturedRefresh = new Promise(resolve => { signalRefreshCaptured = resolve; });
  const delayedRefresh = new Promise(resolve => { releaseRefresh = resolve; });
  await page.route('**/api/state', async route => {
    const response = await route.fetch();
    const body = await response.json();
    signalRefreshCaptured();
    await delayedRefresh;
    await route.fulfill({ response, json: body });
  });

  await startScopeValueSave(page, 'delayed.source.example.test');
  await capturedRefresh;
  await page.locator('#consoleTarget').selectOption(destinationId);
  await expect(page.locator('#consoleTarget')).toHaveValue(destinationId);
  releaseRefresh();
  await expect(page.locator('#consoleTarget')).toHaveValue(destinationId);
});

test('out-of-order workspace refreshes keep the newest scope state', async ({ page }) => {
  page.on('dialog', dialog => dialog.accept());
  await page.goto('/');
  await expect(page.getByText('WORKSPACE READY')).toBeVisible();
  await createProject(page, { name: 'Refresh ordering', domain: 'ordering.example.test' });

  let releaseFirstRefresh;
  let signalFirstRefresh;
  const firstRefreshCaptured = new Promise(resolve => { signalFirstRefresh = resolve; });
  const delayedFirstRefresh = new Promise(resolve => { releaseFirstRefresh = resolve; });
  let stateRefreshCount = 0;
  await page.route('**/api/state', async route => {
    const response = await route.fetch();
    const body = await response.json();
    stateRefreshCount += 1;
    if (stateRefreshCount === 1) {
      signalFirstRefresh();
      await delayedFirstRefresh;
    }
    await route.fulfill({ response, json: body });
  });

  await startScopeValueSave(page, 'first.ordering.example.test');
  await firstRefreshCaptured;
  await page.locator('#scopeManagerDialog').getByRole('button', { name: 'Done', exact: true }).click();
  await createProject(page, { name: 'Created during refresh', domain: 'newer.example.test' });
  const newerProjectId = await targetOptionValue(page, 'Created during refresh');
  await expect(page.locator('#consoleTarget')).toHaveValue(newerProjectId);
  releaseFirstRefresh();
  await expect(page.locator('#consoleTarget')).toHaveValue(newerProjectId);
  await expect(page.locator('#consoleTarget option').filter({ hasText: 'Created during refresh' })).toHaveCount(1);
  expect(stateRefreshCount).toBe(2);
});

test('synthetic scan lifecycle, 12,000 candidate paging, live events, and partial session', async ({ page }) => {
  page.on('dialog', dialog => dialog.accept());
  await page.goto('/');
  await createProject(page, { name: 'Scan fixture' });
  await page.getByRole('button', { name: 'Manage Scopes', exact: true }).click();
  await page.locator('#scopeManagerList').getByRole('button', { name: 'Confirm', exact: true }).first().click();
  await page.locator('#scopeManagerDialog').getByRole('button', { name: 'Done', exact: true }).click();
  await expect(page.locator('#scopeState')).toContainText('CONFIRMED');
  await page.locator('#authCheck').check();

  const candidates = Array.from({ length: 12_000 }, (_, index) => index === 0 ? 'example.test' : `host-${index}.example.test`);
  await configurePreparationMock(page, candidates);
  let scanComplete = false;
  await page.route('**/api/scan', route => route.fulfill({ json: {
    id: 'abc123def456', session_id: 'abc123def456', state: 'running', started_at: '2026-12-04T00:00:00Z',
  } }));
  await page.route(/\/api\/scan\/job\?id=/, async route => {
    if (!scanComplete) {
      scanComplete = true;
      await route.fulfill({ json: { id: 'abc123def456', state: 'running', events: [{ module: 'http_snapshot', status: 'running', detail: 'Synthetic HTTP fixture in progress.' }] } });
      return;
    }
    scanComplete = 'done';
    await route.fulfill({ json: { id: 'abc123def456', state: 'completed', events: [{ module: 'http_snapshot', status: 'partial', detail: 'Synthetic provider fixture unavailable.' }], result: { status: 'partial' } } });
  });
  await page.route('**/api/state', async route => {
    const response = await route.fetch();
    const body = await response.json();
    if (scanComplete === 'done' && body.targets?.length) {
      const session = { id: 'abc123def456', scan_type: 'target', status: 'partial', completed_at: '2026-12-04T00:00:00Z', scopes: body.targets[0].scopes, selected_scope_snapshots: body.targets[0].scopes };
      body.targets[0].recon_history = [...(body.targets[0].recon_history || []), session];
    }
    await route.fulfill({ response, json: body });
  });
  await page.route('**/sessions/abc123def456', route => route.fulfill({ json: {
    session_id: 'abc123def456', scan_type: 'target', status: 'partial', completed_at: '2026-12-04T00:00:00Z',
    scopes: [{ id: 'synthetic-scope', type: 'root_domain', value: 'example.test' }],
    selected_scope_snapshots: [{ id: 'synthetic-scope', type: 'root_domain', value: 'example.test' }],
    events: [{ module: 'http_snapshot', status: 'partial', detail: 'Synthetic provider fixture unavailable.' }],
    modules: { http_snapshot: { status: 'partial', execution_status: 'completed', reason_code: 'provider_error', evaluated: 1, discovered: 0, not_evaluated: 1, limitations: ['Synthetic provider unavailable'] } },
  } }));

  await page.locator('#targetScanButton').click();
  await expect(page.locator('#scanPreparingDialog')).toBeVisible();
  await expect(page.locator('#scanPreparingOperation')).toContainText('Synthetic');
  await capture(page, '07-scan-preparation.png');
  await expect(page.locator('#scanReviewDialog')).toBeVisible({ timeout: 10_000 });
  await capture(page, '08-scan-review.png');
  await page.locator('#scanReviewDialog details summary').click();
  await page.locator('#candidateInventoryMore').click();
  await expect(page.locator('#scanExcludedHosts li')).toHaveCount(200);
  await expect(page.locator('#candidateInventoryCount')).toContainText('12000 discovered total');
  await capture(page, '11-large-host-inventory.png');
  await page.locator('#preparedCandidateSearch').fill('host-11999');
  await expect(page.locator('#scanExcludedHosts')).toContainText('host-11999.example.test');
  await expect(page.locator('#scanExcludedHosts li')).toHaveCount(1);
  await page.locator('#confirmActiveHosts').check();
  await page.locator('#confirmPreparedScanButton').click();
  await expect(page.locator('#scanMessage')).toContainText('Scan running', { timeout: 10_000 });
  await capture(page, '09-live-scan-progress.png');
  await expect(page.locator('#scanMessage')).toContainText('Saved scan: Partial coverage.', { timeout: 15_000 });
  await page.reload();
  await expect(page.locator('#sessionIdentity')).toContainText(/partial/i, { timeout: 10_000 });
  await capture(page, '10-partial-scan-summary.png');
});

test('workspace backup, reset cancel/confirm, and four responsive viewports', async ({ page }) => {
  await page.goto('/');
  await page.evaluate(() => {
    localStorage.setItem('recondeck.console.notes-collapsed', 'true');
    sessionStorage.setItem('recondeck.note-draft.v1:synthetic', 'discard on reset');
  });
  await createProject(page, { name: 'Reset fixture' });
  await page.getByRole('button', { name: 'Workspace', exact: true }).click();
  await expect(page.locator('#workspaceSummary')).toContainText('1');
  await capture(page, '12-workspace-backup.png');
  const downloadPromise = page.waitForEvent('download');
  await page.getByRole('link', { name: /Backup \/ export workspace/i }).click();
  const download = await downloadPromise;
  expect(download.suggestedFilename()).toMatch(/\.zip$/i);

  await page.getByRole('button', { name: 'Reset workspace', exact: true }).click();
  await expect(page.locator('#workspaceResetDialog')).toBeVisible();
  await expect(page.locator('#workspaceResetCounts')).toContainText('1 projects');
  await capture(page, '13-workspace-reset-confirmation.png');
  await page.locator('#workspaceResetDialog').getByRole('button', { name: 'Cancel' }).click();
  await expect(page.locator('#workspaceResetDialog')).toBeHidden();
  await expect(page.locator('#workspaceSummary')).toContainText('1');
  await page.getByRole('button', { name: 'Reset workspace', exact: true }).click();
  await page.locator('#workspaceResetConfirm').fill('RESET WORKSPACE');
  await expect(page.locator('#confirmWorkspaceResetButton')).toBeEnabled();
  await page.route('**/api/workspace/reset', async route => {
    await new Promise(resolve => setTimeout(resolve, 350));
    const response = await route.fetch();
    await route.fulfill({ response });
  });
  await page.locator('#confirmWorkspaceResetButton').click();
  await expect(page.locator('#confirmWorkspaceResetButton')).toBeDisabled();
  await expect(page.locator('#workspaceResetStatus')).toContainText('resetting the local workspace');
  await expect(page.locator('#workspaceResetDialog')).toBeHidden();
  await expect(page.locator('#workspaceSummary')).toContainText('0', { timeout: 10_000 });
  await expect(page.locator('#consoleTarget')).toContainText('No targets');
  await expect.poll(() => page.evaluate(() => localStorage.getItem('recondeck.console.notes-collapsed'))).toBe('true');
  await expect.poll(() => page.evaluate(() => sessionStorage.getItem('recondeck.note-draft.v1:synthetic'))).toBeNull();

  const sizes = [
    ['1280x720', 1280, 720], ['1366x768', 1366, 768], ['1440x900', 1440, 900], ['1920x1080', 1920, 1080],
  ];
  for (const [label, width, height] of sizes) {
    await page.setViewportSize({ width, height });
    const metrics = await page.evaluate(() => ({ viewport: document.documentElement.clientWidth, content: document.documentElement.scrollWidth }));
    expect(metrics.content, `horizontal overflow at ${label}`).toBeLessThanOrEqual(metrics.viewport + 1);
    await capture(page, label === '1920x1080' ? '14-responsive-layout.png' : `responsive-${label}.png`);
  }
});

test('reconnect to preparation, prevent duplicate scans, and cancel before active work', async ({ page }) => {
  page.on('dialog', dialog => dialog.accept());
  await page.goto('/');
  await createProject(page, { name: 'Cancellation fixture' });
  await page.getByRole('button', { name: 'Manage Scopes', exact: true }).click();
  await page.locator('#scopeManagerList').getByRole('button', { name: 'Confirm', exact: true }).first().click();
  await page.locator('#scopeManagerDialog').getByRole('button', { name: 'Done', exact: true }).click();
  await page.locator('#authCheck').check();

  let started = false;
  let cancelled = false;
  let preparationRequests = 0;
  let activeRequests = 0;
  let scanRequests = 0;
  await page.route('**/api/scan/active?*', async route => {
    activeRequests += 1;
    if (!started) return route.fulfill({ json: { state: 'idle' } });
    await route.fulfill({ json: { id: 'prep-cancel-1', kind: 'prepare', state: 'running', operation: 'Synthetic preparation resumed after reload.', events: [{ module: 'discovery', status: 'running', detail: 'Synthetic event' }] } });
  });
  await page.route('**/api/scan/prepare', async route => {
    preparationRequests += 1;
    started = true;
    await route.fulfill({ json: { id: 'prep-cancel-1', state: 'queued' } });
  });
  await page.route(/\/api\/scan\/prepare\/job\?id=/, async route => {
    if (cancelled) return route.fulfill({ json: { id: 'prep-cancel-1', kind: 'prepare', state: 'cancelled', error: 'Synthetic preparation cancelled.' } });
    await route.fulfill({ json: { id: 'prep-cancel-1', kind: 'prepare', state: 'running', operation: 'Synthetic preparation is still running.', events: [] } });
  });
  await page.route('**/api/scan/cancel', async route => {
    cancelled = true;
    await route.fulfill({ json: { id: 'prep-cancel-1', state: 'cancelling' } });
  });
  await page.route('**/api/scan', async route => {
    if (route.request().method() === 'POST') scanRequests += 1;
    await route.fallback();
  });

  await page.locator('#targetScanButton').click();
  await expect(page.locator('#scanPreparingDialog')).toBeVisible();
  await expect(page.locator('#cancelScanButton')).toBeVisible();
  await expect(page.locator('#scopeScanButton')).toBeDisabled();
  await expect(page.locator('#scanPreparingOperation')).toContainText('Synthetic preparation is still running.');
  await page.reload();
  await expect(page.locator('#scanPreparingDialog')).toBeVisible();
  await expect(page.locator('#scanPreparingOperation')).toContainText('resumed after reload');
  await expect(page.locator('#cancelScanButton')).toBeVisible();
  await page.locator('#cancelPreparingButton').click();
  await expect(page.locator('#cancelScanButton')).toBeHidden();
  await expect(page.locator('#scanPreparingDialog')).toBeHidden();
  expect(preparationRequests).toBe(1);
  expect(activeRequests).toBeGreaterThan(0);
  expect(scanRequests).toBe(0);
  expect(cancelled).toBe(true);
});

test('delayed project save feedback, duplicate prevention, and note retry recovery', async ({ page }) => {
  await page.goto('/');
  let createRequests = 0;
  await page.route('**/api/targets', async route => {
    if (route.request().method() !== 'POST') return route.fallback();
    createRequests += 1;
    await new Promise(resolve => setTimeout(resolve, 350));
    if (createRequests === 1) {
      await route.fulfill({ status: 503, contentType: 'application/json', body: JSON.stringify({ error: 'Synthetic temporary failure.' }) });
      return;
    }
    const response = await route.fetch();
    await route.fulfill({ response });
  });
  await page.getByRole('button', { name: /New Target/i }).click();
  await page.locator('#wizardName').fill('Loading fixture');
  await page.locator('#wizardNext').click();
  await page.locator('#wizardScopeValue').fill('loading.example.test');
  await page.locator('#wizardNext').click();
  await page.locator('#wizardReviewConfirm').check();
  await page.locator('#wizardSave').click();
  await expect(page.locator('#wizardSave')).toBeDisabled();
  await expect(page.locator('#wizardSave')).toHaveText('Creating…');
  await page.locator('#wizardSave').evaluate(button => button.click());
  await expect(page.locator('#toast')).toContainText('Synthetic temporary failure.');
  await expect(page.locator('#wizardSave')).toBeEnabled();
  expect(createRequests).toBe(1);
  await page.locator('#wizardSave').click();
  await expect(page.locator('#targetWizard')).toBeHidden();
  expect(createRequests).toBe(2);

  let noteSaves = 0;
  await page.route(/\/api\/targets\/[a-f0-9]{12}\/notes\/[a-f0-9]{12}\/save$/, async route => {
    noteSaves += 1;
    await new Promise(resolve => setTimeout(resolve, 250));
    if (noteSaves === 1) {
      await route.fulfill({ status: 503, contentType: 'application/json', body: JSON.stringify({ error: 'Synthetic note save failure.' }) });
      return;
    }
    const response = await route.fetch();
    await route.fulfill({ response });
  });
  await page.locator('#notesEditor').fill('A note draft to exercise retry feedback.');
  await expect(page.locator('#noteSaveState')).toContainText('Save failed', { timeout: 10_000 });
  await expect(page.locator('#retrySaveButton')).toBeVisible();
  await page.locator('#retrySaveButton').click();
  await expect(page.locator('#noteSaveState')).toContainText('Saved', { timeout: 10_000 });
  expect(noteSaves).toBe(2);
});

test('scope defaults, multi-selection, authorization invalidation, and scan request boundaries', async ({ page }) => {
  page.on('dialog', dialog => dialog.accept());
  await page.goto('/');
  await createProject(page, { name: 'Scope boundaries', domain: 'example.test' });
  await page.getByRole('button', { name: 'Manage Scopes', exact: true }).click();
  const defaultRow = page.locator('#scopeManagerList').getByRole('listitem').first();
  let releaseConfirm;
  const confirmGate = new Promise(resolve => { releaseConfirm = resolve; });
  await page.route(/\/api\/scopes\/[a-f0-9]{12}\/confirm$/, async route => {
    await confirmGate;
    const response = await route.fetch();
    await route.fulfill({ response });
  });
  const initialConfirm = await defaultRow.getByRole('button', { name: 'Confirm', exact: true }).elementHandle();
  await initialConfirm.evaluate(button => button.click());
  await expect.poll(() => initialConfirm.evaluate(button => button.disabled)).toBe(true);
  await expect.poll(() => initialConfirm.evaluate(button => button.textContent)).toContain('Confirming');
  releaseConfirm();
  await expect(defaultRow).toContainText('Confirmed');
  await addAndConfirmScope(page, 'api.example.test');
  await addAndConfirmScope(page, 'admin.example.test');
  const apiRow = page.locator('#scopeManagerList').getByRole('listitem').filter({ hasText: 'api.example.test' });
  let releaseDefault;
  const defaultGate = new Promise(resolve => { releaseDefault = resolve; });
  await page.route(/\/api\/targets\/[a-f0-9]{12}\/default-scope$/, async route => {
    await defaultGate;
    const response = await route.fetch();
    await route.fulfill({ response });
  });
  const defaultButton = await apiRow.getByRole('button', { name: 'Make default', exact: true }).elementHandle();
  await defaultButton.evaluate(button => button.click());
  await expect.poll(() => defaultButton.evaluate(button => button.disabled)).toBe(true);
  await expect.poll(() => defaultButton.evaluate(button => button.textContent)).toContain('Updating default');
  releaseDefault();
  await expect(apiRow).toContainText('default scope');
  await page.locator('#scopeManagerDialog').getByRole('button', { name: 'Done', exact: true }).click();

  const currentScopes = await page.locator('.scope-row').evaluateAll(rows => rows.map(row => ({
    id: row.querySelector('.scan-scope').value,
    value: row.querySelector('.scope-check code').textContent,
  })));
  const ids = Object.fromEntries(currentScopes.map(scope => [scope.value, scope.id]));
  const scopesById = Object.fromEntries(currentScopes.map(scope => [scope.id, scope]));
  const prepRequests = [];
  let prepBody;
  await page.route('**/api/scan/prepare', async route => {
    prepBody = route.request().postDataJSON();
    prepRequests.push(prepBody);
    await route.fulfill({ json: { id: `prep-scope-${prepRequests.length}`, state: 'queued' } });
  });
  await page.route(/\/api\/scan\/prepare\/job\?id=/, async route => {
    const chosen = prepBody.scan_type === 'target' ? [scopesById[ids['api.example.test']]] : prepBody.scope_ids.map(id => scopesById[id]);
    await route.fulfill({ json: {
      id: `prep-scope-${prepRequests.length}`, kind: 'prepare', state: 'awaiting_review',
      result: {
        target_id: prepBody.target_id, scan_type: prepBody.scan_type, preparation_id: `prep-scope-${prepRequests.length}`,
        counts: { discovered: chosen.length, authorized: chosen.length, active_hosts: chosen.length },
        discovered_hosts: chosen.map(scope => scope.value), authorized_hosts: chosen.map(scope => scope.value),
        excluded_candidates: [], scopes: chosen, candidate_states: Object.fromEntries(chosen.map(scope => [scope.value, 'AUTHORIZED'])),
        active_requests: {}, discoveries: {},
      },
    } });
  });
  await page.route('**/api/scan/cancel', route => route.fulfill({ json: { state: 'cancelled' } }));

  await page.locator('#authCheck').check();
  await page.locator('#targetScanButton').click();
  await expect(page.locator('#scanReviewDialog')).toBeVisible();
  expect(prepRequests[0].scan_type).toBe('target');
  expect(prepRequests[0].scope_ids).toEqual([]);
  await expect(page.locator('#scanPreparationSummary')).toContainText('api.example.test');
  await expect(page.locator('#scanPreparationSummary')).not.toContainText('example.test · root_domain');
  await page.locator('#scanReviewDialog').getByRole('button', { name: 'Cancel', exact: true }).click();
  await expect(page.locator('#scanReviewDialog')).toBeHidden();

  const apiCheckbox = page.locator(`.scan-scope[value="${ids['api.example.test']}"]`);
  const adminCheckbox = page.locator(`.scan-scope[value="${ids['admin.example.test']}"]`);
  const rootCheckbox = page.locator(`.scan-scope[value="${ids['example.test']}"]`);
  await apiCheckbox.check();
  await adminCheckbox.check();
  await expect(page.locator('#scopeControls #selectedScopeCount')).toContainText('2 selected');
  await adminCheckbox.uncheck();
  await expect(page.locator('#scopeControls #selectedScopeCount')).toContainText('1 selected');
  await rootCheckbox.check();
  await page.locator('#authCheck').check();
  await page.locator('#scopeScanButton').click();
  await expect(page.locator('#scanReviewDialog')).toBeVisible();
  expect(prepRequests[1].scan_type).toBe('scope');
  expect([...prepRequests[1].scope_ids].sort()).toEqual([ids['api.example.test'], ids['example.test']].sort());
  await expect(page.locator('#scanPreparationSummary')).toContainText('api.example.test');
  await expect(page.locator('#scanPreparationSummary')).toContainText('example.test');
  await expect(page.locator('#scanPreparationSummary')).not.toContainText('admin.example.test');
  const staleEdit = await page.request.post(`/api/scopes/${ids['api.example.test']}/edit`, {
    data: { type: 'hostname', value: 'api-v2.example.test', authorized: false },
  });
  expect(staleEdit.ok()).toBeTruthy();
  await page.locator('#confirmActiveHosts').check();
  await page.locator('#confirmPreparedScanButton').click();
  await expect(page.locator('#scanMessage')).toContainText('Scan failed:', { timeout: 10_000 });
  await page.reload();
  await expect(page.locator('#scopeState')).toContainText('SCOPE REVIEW REQUIRED');
  await expect(page.locator('#scopeList')).toContainText('api-v2.example.test');
  expect(prepRequests).toHaveLength(2);
});

test('100 and 1,000 synthetic candidates stay bounded, searchable, and accurately counted', async ({ page }) => {
  page.on('dialog', dialog => dialog.accept());
  await page.goto('/');
  await createProject(page, { name: 'Inventory sizes' });
  await page.getByRole('button', { name: 'Manage Scopes', exact: true }).click();
  await page.locator('#scopeManagerList').getByRole('button', { name: 'Confirm', exact: true }).first().click();
  await page.locator('#scopeManagerDialog').getByRole('button', { name: 'Done', exact: true }).click();
  await page.locator('#authCheck').check();
  let candidates = [];
  let targetId = '';
  await page.route('**/api/scan/prepare', async route => {
    targetId = route.request().postDataJSON().target_id;
    await route.fulfill({ json: { id: 'prep-inventory-sizes', state: 'queued' } });
  });
  await page.route(/\/api\/scan\/prepare\/job\?id=/, async route => {
    await route.fulfill({ json: {
      id: 'prep-inventory-sizes', kind: 'prepare', state: 'awaiting_review',
      result: {
        target_id: targetId, scan_type: 'target', preparation_id: 'prep-inventory-sizes',
        counts: { discovered: candidates.length, authorized: 1, outside_selected_scope: candidates.length - 1, active_hosts: 1 },
        discovered_hosts: candidates, authorized_hosts: ['example.test'], excluded_candidates: candidates.slice(1),
        scopes: [{ id: 'synthetic-default', type: 'hostname', value: 'example.test' }],
        candidate_states: Object.fromEntries(candidates.map((host, index) => [host, index ? 'OUTSIDE_SELECTED_SCOPE' : 'AUTHORIZED'])),
        active_requests: {}, discoveries: {},
      },
    } });
  });
  await page.route('**/api/scan/cancel', route => route.fulfill({ json: { state: 'cancelled' } }));

  for (const size of [100, 1_000]) {
    candidates = Array.from({ length: size }, (_, index) => index === 0 ? 'example.test' : `fixture-${index}.example.test`);
    await page.locator('#targetScanButton').click();
    await expect(page.locator('#scanReviewDialog')).toBeVisible({ timeout: 10_000 });
    await page.locator('#scanReviewDialog details').evaluate(details => { details.open = true; });
    await page.locator('#preparedCandidateSearch').fill('');
    await expect(page.locator('#candidateInventoryCount')).toContainText(`${size} discovered total`);
    await expect(page.locator('#scanExcludedHosts li')).toHaveCount(Math.min(100, size));
    if (size > 100) {
      await expect(page.locator('#candidateInventoryMore')).toBeVisible();
      await page.locator('#candidateInventoryMore').click();
      await expect(page.locator('#scanExcludedHosts li')).toHaveCount(200);
    }
    await page.locator('#preparedCandidateSearch').fill(`fixture-${size - 1}`);
    await expect(page.locator('#scanExcludedHosts li')).toHaveCount(1);
    await expect(page.locator('#scanExcludedHosts')).toContainText(`fixture-${size - 1}.example.test`);
    await expect(page.locator('#scanExcludedHosts')).toContainText('OUTSIDE SELECTED SCOPE');
    await page.locator('#scanReviewDialog').getByRole('button', { name: 'Cancel', exact: true }).click();
    await expect(page.locator('#scanReviewDialog')).toBeHidden();
  }
});

test('active scan cancellation acknowledges immediately and ends with a cancelled session', async ({ page }) => {
  page.on('dialog', dialog => dialog.accept());
  await page.goto('/');
  await createProject(page, { name: 'Active cancellation' });
  await page.getByRole('button', { name: 'Manage Scopes', exact: true }).click();
  await page.locator('#scopeManagerList').getByRole('button', { name: 'Confirm', exact: true }).first().click();
  await page.locator('#scopeManagerDialog').getByRole('button', { name: 'Done', exact: true }).click();
  await page.locator('#authCheck').check();
  await configurePreparationMock(page, ['example.test']);

  const sessionId = 'cafe12345678';
  let scanCreates = 0;
  let moduleExecutions = 0;
  let cancelRequested = false;
  let pollsAfterCancel = 0;
  await page.route('**/api/scan', async route => {
    if (route.request().method() !== 'POST') return route.fallback();
    scanCreates += 1;
    await route.fulfill({ json: { id: sessionId, session_id: sessionId, scan_type: 'target', state: 'running', started_at: '2026-12-04T00:00:00Z' } });
  });
  await page.route(/\/api\/scan\/job\?id=/, async route => {
    let state = 'running';
    if (!cancelRequested) moduleExecutions = 1;
    else state = ++pollsAfterCancel === 1 ? 'cancelling' : 'cancelled';
    await route.fulfill({ json: {
      id: sessionId, session_id: sessionId, state,
      error: state === 'cancelled' ? 'Synthetic cancellation completed.' : '',
      events: [{ module: 'dns', status: 'running', detail: 'One synthetic module began before cancellation.' }],
      result: state === 'cancelled' ? { status: 'cancelled' } : undefined,
    } });
  });
  await page.route('**/api/scan/cancel', async route => {
    cancelRequested = true;
    await new Promise(resolve => setTimeout(resolve, 350));
    await route.fulfill({ json: { id: sessionId, state: 'cancelling' } });
  });
  await page.route('**/api/state', async route => {
    const response = await route.fetch();
    const body = await response.json();
    if (cancelRequested && body.targets?.length) {
      body.targets[0].recon_history = [{ id: sessionId, session_id: sessionId, scan_type: 'target', status: 'cancelled', completed_at: '2026-12-04T00:00:01Z', scopes: body.targets[0].scopes, selected_scope_snapshots: body.targets[0].scopes }];
    }
    await route.fulfill({ response, json: body });
  });
  await page.route(`**/sessions/${sessionId}`, route => route.fulfill({ json: {
    session_id: sessionId, scan_type: 'target', status: 'cancelled', completed_at: '2026-12-04T00:00:01Z',
    selected_scope_snapshots: [{ id: 'synthetic-scope', type: 'hostname', value: 'example.test' }], events: [], modules: {},
  } }));

  await page.locator('#targetScanButton').click();
  await expect(page.locator('#scanReviewDialog')).toBeVisible();
  await page.locator('#confirmActiveHosts').check();
  await page.locator('#confirmPreparedScanButton').click();
  await expect(page.locator('#scanMessage')).toContainText('Scan running');
  expect(scanCreates).toBe(1);
  await page.locator('#cancelScanButton').click();
  await expect(page.locator('#cancelScanButton')).toBeDisabled();
  await expect(page.locator('#cancelScanButton')).toHaveText(/Cancelling/i);
  await expect(page.locator('#scanMessage')).toContainText('Cancellation requested. Waiting');
  await expect(page.locator('#scanMessage')).toContainText('Cancelled:', { timeout: 10_000 });
  await expect(page.locator('#sessionIdentity')).toContainText('Cancelled', { timeout: 10_000 });
  expect(pollsAfterCancel).toBeGreaterThanOrEqual(2);
  expect(moduleExecutions).toBe(1);
  expect(scanCreates).toBe(1);
});

test('refresh during active execution reconnects one job and restores its final session', async ({ page }) => {
  page.on('dialog', dialog => dialog.accept());
  await page.goto('/');
  await createProject(page, { name: 'Execution reconnect' });
  await page.getByRole('button', { name: 'Manage Scopes', exact: true }).click();
  await page.locator('#scopeManagerList').getByRole('button', { name: 'Confirm', exact: true }).first().click();
  await page.locator('#scopeManagerDialog').getByRole('button', { name: 'Done', exact: true }).click();
  await page.locator('#authCheck').check();
  await configurePreparationMock(page, ['example.test']);

  const sessionId = 'beef12345678';
  let targetId = '';
  let scanCreates = 0;
  let reconnects = 0;
  let polls = 0;
  let completed = false;
  await page.route('**/api/scan', async route => {
    if (route.request().method() !== 'POST') return route.fallback();
    scanCreates += 1;
    targetId = route.request().postDataJSON().target_id;
    await route.fulfill({ json: { id: sessionId, session_id: sessionId, target_id: targetId, scan_type: 'target', state: 'running', started_at: '2026-12-04T00:00:00Z', selected_scope_snapshots: [{ id: 'synthetic-scope', type: 'hostname', value: 'example.test' }] } });
  });
  await page.route('**/api/scan/active?*', async route => {
    if (!scanCreates) return route.fulfill({ json: { state: 'idle' } });
    reconnects += 1;
    await route.fulfill({ json: {
      id: sessionId, session_id: sessionId, target_id: targetId, kind: 'scan', scan_type: 'target', state: 'running',
      started_at: '2026-12-04T00:00:00Z', selected_scope_snapshots: [{ id: 'synthetic-scope', type: 'hostname', value: 'example.test' }],
      events: [{ module: 'http_snapshot', status: 'running', detail: 'Restored synthetic execution.' }],
    } });
  });
  await page.route(/\/api\/scan\/job\?id=/, async route => {
    polls += 1;
    if (reconnects < 1 || polls < 3) {
      await route.fulfill({ json: { id: sessionId, state: 'running', events: [{ module: 'http_snapshot', status: 'running', detail: 'Synthetic execution remains active.' }] } });
      return;
    }
    completed = true;
    await route.fulfill({ json: { id: sessionId, state: 'completed', result: { status: 'complete' }, events: [{ module: 'http_snapshot', status: 'completed', detail: 'Synthetic execution completed after reconnect.' }] } });
  });
  await page.route('**/api/state', async route => {
    const response = await route.fetch();
    const body = await response.json();
    if (completed && body.targets?.length) {
      body.targets[0].recon_history = [{ id: sessionId, session_id: sessionId, scan_type: 'target', status: 'complete', completed_at: '2026-12-04T00:00:02Z', scopes: body.targets[0].scopes, selected_scope_snapshots: body.targets[0].scopes }];
    }
    await route.fulfill({ response, json: body });
  });
  await page.route(`**/sessions/${sessionId}`, route => route.fulfill({ json: {
    session_id: sessionId, scan_type: 'target', status: 'complete', completed_at: '2026-12-04T00:00:02Z',
    selected_scope_snapshots: [{ id: 'synthetic-scope', type: 'hostname', value: 'example.test' }], events: [], modules: {},
  } }));

  await page.locator('#targetScanButton').click();
  await expect(page.locator('#scanReviewDialog')).toBeVisible();
  await page.locator('#confirmActiveHosts').check();
  await page.locator('#confirmPreparedScanButton').click();
  await expect(page.locator('#scanMessage')).toContainText('Scan running');
  await page.reload();
  await expect(page.locator('#scanMessage')).toContainText('Saved scan: Complete coverage.', { timeout: 15_000 });
  await expect(page.locator('#sessionIdentity')).toContainText('Complete', { timeout: 10_000 });
  expect(reconnects).toBeGreaterThan(0);
  expect(polls).toBeGreaterThan(0);
  expect(scanCreates).toBe(1);
  await page.locator('#targetScanButton').evaluate(button => button.click());
  expect(scanCreates).toBe(1);
});

test('historical sessions and saved scope filters stay isolated from next-scan scopes and project evidence', async ({ page }) => {
  page.on('dialog', dialog => dialog.accept());
  const scopeOne = { id: 'scope-one-0001', type: 'hostname', value: 'example.test' };
  const scopeTwo = { id: 'scope-two-0002', type: 'hostname', value: 'api.example.test' };
  const oldId = '111111111111';
  const newId = '222222222222';
  const otherId = '333333333333';
  const sessionsByDomain = {
    'example.test': [
      { id: oldId, session_id: oldId, scan_type: 'target', status: 'completed', completed_at: '2026-12-01T00:00:00Z', scopes: [scopeOne, scopeTwo], selected_scope_snapshots: [scopeOne, scopeTwo] },
      { id: newId, session_id: newId, scan_type: 'scope', status: 'partial', completed_at: '2026-12-02T00:00:00Z', scopes: [scopeOne, scopeTwo], selected_scope_snapshots: [scopeOne, scopeTwo] },
    ],
    'other.example.test': [
      { id: otherId, session_id: otherId, scan_type: 'target', status: 'completed', completed_at: '2026-12-03T00:00:00Z', scopes: [scopeOne], selected_scope_snapshots: [scopeOne] },
    ],
  };
  const deleted = [];
  await page.route('**/api/state', async route => {
    const response = await route.fetch();
    const body = await response.json();
    for (const target of body.targets || []) target.recon_history = [...(sessionsByDomain[target.domain] || [])];
    await route.fulfill({ response, json: body });
  });
  await page.route(/\/api\/targets\/[a-f0-9]{12}\/sessions\/[a-f0-9]{12}$/, async route => {
    const sessionId = route.request().url().split('/').at(-1);
    if (sessionId === oldId) await new Promise(resolve => setTimeout(resolve, 450));
    const record = Object.values(sessionsByDomain).flat().find(item => item.id === sessionId);
    const oldSession = sessionId === oldId;
    await route.fulfill({ json: {
      session_id: sessionId, scan_type: record?.scan_type || 'target', status: record?.status || 'completed', completed_at: record?.completed_at,
      scopes: record?.scopes || [], selected_scope_snapshots: record?.selected_scope_snapshots || [],
      scope_results: [
        { scopes: [scopeOne], hosts: [{ host: oldSession ? 'apex-old.test' : `apex-${sessionId.slice(0, 3)}.test`, ips: ['203.0.113.10'] }], inventory: { discovered_candidates: 1, displayed_candidates: 1, authorized_hosts: 1 } },
        ...(sessionId === otherId ? [] : [{ scopes: [scopeTwo], hosts: [{ host: oldSession ? 'api-old.test' : 'api-new.test', ips: ['203.0.113.20'] }], inventory: { discovered_candidates: 1, displayed_candidates: 1, authorized_hosts: 1 } }]),
      ],
      hosts: sessionId === otherId
        ? [{ host: 'apex-other.test', ips: ['203.0.113.30'] }]
        : [{ host: oldSession ? 'apex-old.test' : 'apex-new.test', ips: ['203.0.113.10'] }, { host: oldSession ? 'api-old.test' : 'api-new.test', ips: ['203.0.113.20'] }],
      events: [], modules: {},
    } });
  });
  await page.route('**/api/delete/scan', async route => {
    const body = route.request().postDataJSON();
    deleted.push(body);
    const group = body.target_id === firstTargetId ? sessionsByDomain['example.test'] : sessionsByDomain['other.example.test'];
    const index = group.findIndex(item => item.id === body.scan_id);
    if (index >= 0) group.splice(index, 1);
    await route.fulfill({ json: { ok: true } });
  });

  await page.goto('/');
  await createProject(page, { name: 'Historical target', domain: 'example.test' });
  let firstTargetId = await page.locator('#consoleTarget').inputValue();
  await page.getByRole('button', { name: 'Manage Scopes', exact: true }).click();
  await page.locator('#scopeManagerList').getByRole('button', { name: 'Confirm', exact: true }).first().click();
  await page.locator('#scopeManagerDialog').getByRole('button', { name: 'Done', exact: true }).click();
  await page.locator('.scan-scope').first().check();
  await createProject(page, { name: 'Unrelated evidence', domain: 'other.example.test' });
  const otherTargetId = await page.locator('#consoleTarget').inputValue();

  await page.locator('#consoleTarget').selectOption(firstTargetId);
  await expect(page.locator('#sessionSelect')).toHaveValue(newId);
  await expect(page.locator('#sessionIdentity')).toContainText('Partial', { timeout: 10_000 });
  await page.locator('#sessionSelect').selectOption(oldId);
  await page.locator('#sessionSelect').selectOption(newId);
  await expect(page.locator('#sessionIdentity')).toContainText('Partial', { timeout: 10_000 });
  await page.locator('#resultScopeSelect').selectOption(scopeTwo.id);
  await expect(page.locator('#hostTopology')).toContainText('api-new.test', { timeout: 10_000 });
  await page.locator('#resultScopeSelect').selectOption(scopeOne.id);
  await expect(page.locator('#hostTopology')).toContainText('apex-222.test');
  await page.locator('#resultScopeSelect').selectOption(scopeTwo.id);
  await expect(page.locator('#hostTopology')).toContainText('api-new.test');
  await expect(page.locator('.scan-scope').first()).toBeChecked();

  await page.getByRole('button', { name: 'Targets', exact: true }).click();
  await page.getByRole('button', { name: `Delete scan record ${newId}` }).click();
  await expect(page.locator('#toast')).toContainText('Saved scan record deleted.');
  expect(deleted.at(-1).target_id).toBe(firstTargetId);
  expect(deleted.at(-1).scan_id).toBe(newId);
  await page.getByRole('button', { name: 'Console', exact: true }).click();
  await expect(page.locator('#sessionSelect')).toHaveValue(oldId);
  await expect(page.locator('#hostTopology')).toContainText('apex-old.test', { timeout: 10_000 });
  await page.getByRole('button', { name: 'Targets', exact: true }).click();
  await page.getByRole('button', { name: `Delete scan record ${oldId}` }).click();
  await expect(page.locator('#toast')).toContainText('Saved scan record deleted.');
  await page.getByRole('button', { name: 'Console', exact: true }).click();
  await expect(page.locator('#sessionSelect')).toBeDisabled();
  await expect(page.locator('#sessionIdentity')).toContainText('No session selected');
  await expect(page.locator('#hostTopology')).not.toContainText('apex-old.test');

  await page.locator('#consoleTarget').selectOption(otherTargetId);
  await expect(page.locator('#sessionSelect')).toHaveValue(otherId);
  await expect(page.locator('#sessionIdentity')).toContainText('Completed', { timeout: 10_000 });
  expect(sessionsByDomain['other.example.test'].map(item => item.id)).toEqual([otherId]);
  expect(sessionsByDomain['example.test']).toEqual([]);
});

test('finding save and report fetch show pending state and recover from a delayed failure', async ({ page }) => {
  page.on('dialog', dialog => dialog.accept());
  const sessionId = 'abcdef123456';
  await page.route('**/api/state', async route => {
    const response = await route.fetch();
    const body = await response.json();
    for (const target of body.targets || []) {
      target.recon_history = [{ id: sessionId, session_id: sessionId, scan_type: 'target', status: 'completed', completed_at: '2026-12-03T00:00:00Z', scopes: [], selected_scope_snapshots: [] }];
    }
    await route.fulfill({ response, json: body });
  });
  await page.goto('/');
  await createProject(page, { name: 'Action feedback fixture' });
  let findingCreates = 0;
  await page.route('**/api/findings', async route => {
    findingCreates += 1;
    await new Promise(resolve => setTimeout(resolve, 400));
    const response = await route.fetch();
    await route.fulfill({ response });
  });
  await page.getByRole('button', { name: 'Findings', exact: true }).click();
  await page.getByRole('button', { name: /Add finding/i }).click();
  await page.locator('#findingTitle').fill('Synthetic reviewed observation');
  const findingSave = page.locator('#findingModal .modalfoot .btn:last-child');
  await findingSave.evaluate(button => button.click());
  await expect(findingSave).toBeDisabled();
  await expect(findingSave).toContainText('Saving finding');
  await expect(page.locator('#toast')).toContainText('Finding saved.');
  await expect(findingSave).toBeEnabled();
  expect(findingCreates).toBe(1);

  let sessionReads = 0;
  await page.route(new RegExp(`/api/targets/[a-f0-9]{12}/sessions/${sessionId}$`), async route => {
    sessionReads += 1;
    await new Promise(resolve => setTimeout(resolve, 400));
    await route.fulfill({ status: 503, contentType: 'application/json', body: JSON.stringify({ error: 'Synthetic report fixture unavailable' }) });
  });
  await page.getByRole('button', { name: 'Reports', exact: true }).click();
  await expect(page.locator('#reportSession')).toHaveValue(sessionId);
  const popupPromise = page.waitForEvent('popup');
  await page.locator('#generateReportButton').click();
  const popup = await popupPromise;
  await expect(page.locator('#generateReportButton')).toBeDisabled();
  await expect(page.locator('#reportStatus')).toContainText('Loading the selected session');
  await expect(page.locator('#reportStatus')).toContainText('Synthetic report fixture unavailable');
  await expect(page.locator('#generateReportButton')).toBeEnabled();
  expect(sessionReads).toBeGreaterThan(0);
  expect(popup.isClosed()).toBeTruthy();

  let releaseSetup;
  const setupGate = new Promise(resolve => { releaseSetup = resolve; });
  await page.route('**/api/setup', async route => {
    await setupGate;
    await route.fulfill({ json: { os: 'Synthetic OS', docker_cli: false, docker_ready: false, docker_guide: 'Optional', items: [{ id: 'fixture', name: 'Synthetic tool', description: 'Fixture only', available: true, runtime: 'native', detail: 'Synthetic fixture' }] } });
  });
  await page.route('**/api/diagnostics', route => route.fulfill({ json: { pid: 123, host: '127.0.0.1', port: 8765, project_dir: 'C:/synthetic/project', data_dir: 'C:/synthetic/data', web_dir: 'C:/synthetic/web', server_started_at: '2026-12-03T00:00:00Z' } }));
  await page.getByRole('button', { name: 'Tools & setup', exact: true }).click();
  const checkSetupButton = page.locator('#setup .view-heading button');
  await expect(checkSetupButton).toBeDisabled();
  await expect(checkSetupButton).toContainText('Checking');
  await expect(page.locator('#setupStatus')).toContainText('CHECKING');
  releaseSetup();
  await expect(page.locator('#setupStatus')).toContainText('1/1 TOOLS READY');
  await expect(checkSetupButton).toBeEnabled();
});

test('project edit and deletion disable their controls during delayed writes', async ({ page }) => {
  page.on('dialog', dialog => dialog.accept());
  await page.addInitScript(() => {
    const answers = ['Edited synthetic project', 'Synthetic edit', '', 'REF-1', 'Reviewed authorization notes'];
    window.prompt = () => answers.shift() ?? '';
  });
  await page.goto('/');
  await createProject(page, { name: 'Project action fixture' });
  await page.getByRole('button', { name: 'Targets', exact: true }).click();
  const editButton = page.getByRole('button', { name: 'Edit project', exact: true });
  const editButtonHandle = await editButton.elementHandle();
  let releaseEdit;
  const editGate = new Promise(resolve => { releaseEdit = resolve; });
  let editBody;
  await page.route(/\/api\/targets\/[a-f0-9]{12}\/edit$/, async route => {
    await editGate;
    editBody = route.request().postDataJSON();
    await route.fulfill({ json: { ok: true } });
  });
  await editButton.click();
  await expect.poll(() => editButtonHandle.evaluate(button => button.disabled)).toBe(true);
  await expect.poll(() => editButtonHandle.evaluate(button => button.textContent)).toContain('Saving project');
  releaseEdit();
  await expect(page.locator('#toast')).toContainText('Project settings saved.');
  expect(editBody.name).toBe('Edited synthetic project');
  await expect(page.locator('#targetListFull')).toContainText('Project action fixture');

  const deleteButton = page.getByRole('button', { name: 'Delete project', exact: true });
  const deleteButtonHandle = await deleteButton.elementHandle();
  let releaseDelete;
  const deleteGate = new Promise(resolve => { releaseDelete = resolve; });
  await page.route('**/api/delete/target', async route => {
    await deleteGate;
    const response = await route.fetch();
    await route.fulfill({ response });
  });
  await deleteButton.click();
  await expect.poll(() => deleteButtonHandle.evaluate(button => button.disabled)).toBe(true);
  await expect.poll(() => deleteButtonHandle.evaluate(button => button.textContent)).toContain('Deleting project');
  releaseDelete();
  await expect(page.locator('#targetListFull')).toContainText('Create your first target');
  await expect(page.locator('#toast')).toContainText('Project and associated local records deleted.');
});
