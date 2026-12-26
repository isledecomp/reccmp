import { expect, test } from '@playwright/test';

test.beforeEach(async ({ page }) => {
  await page.goto('diffRows.html');
});

test('Custom component can use the provider', async ({ page }) => {
  await page.addScriptTag({
    content: `
class PerfectToggle extends ReccmpComponent {
  setup() {
    this.addEventListener('click', () => this.dispatchEvent(new ReccmpHidePerfectEvent(true)));
  }

  update({ hidePerfect }) {
    this.textContent = hidePerfect ? 'hidden' : 'shown';
  }
}

customElements.define('perfect-toggle', PerfectToggle);`,
  });

  await page.evaluate(() => {
    document.querySelector('reccmp-provider').prepend(document.createElement('perfect-toggle'));
  });

  const toggle = page.locator('perfect-toggle');
  await expect(toggle).toHaveText('shown');

  await toggle.click();
  await expect(toggle).toHaveText('hidden');
  await expect(page.locator('hide-perfect input')).toBeChecked();
});

test('Components work inside a shadow root', async ({ page }) => {
  await page.evaluate(() => {
    const panel = document.createElement('div');
    panel.attachShadow({ mode: 'open' }).innerHTML = '<hide-perfect></hide-perfect>';
    document.querySelector('reccmp-provider').prepend(panel);
  });

  // Playwright can locate the component if the shadow root is open.
  const checkboxes = page.locator('hide-perfect input');
  await expect(checkboxes).toHaveCount(2);

  // The component in the shadow root changes the app state.
  await checkboxes.first().click();
  await expect(checkboxes.last()).toBeChecked();

  // The component receives changes made in other components.
  await checkboxes.last().click();
  await expect(checkboxes.first()).not.toBeChecked();
});

test('Components can move inside the provider', async ({ page }) => {
  const countListeners = () => page.evaluate(() => document.querySelector('reccmp-provider').listeners.size);
  const before = await countListeners();

  await page.evaluate(() => {
    const provider = document.querySelector('reccmp-provider');
    provider.prepend(document.querySelector('listing-table'));
    provider.append(document.querySelector('hide-perfect'));
  });

  // Make sure the components are not registered twice.
  expect(await countListeners()).toEqual(before);

  const rows = page.locator('tr[data-address]');
  const rowCount = await rows.count();
  await page.locator('hide-perfect input').click();
  await expect(rows).not.toHaveCount(rowCount);

  await page.locator('td[data-col="name"]').filter({ hasText: 'IsleApp::SetupVideoFlags' }).click();
  await expect(page.locator('tr[data-diff]')).toHaveCount(1);
});

test('Report an error for a component outside the provider', async ({ page }) => {
  const message = page.waitForEvent('console');
  await page.evaluate(() => {
    document.body.append(document.createElement('result-count'));
  });
  const error = (await message).text();
  expect(error).toContain('<result-count>');
  expect(error).toContain('<reccmp-provider>');
});

test('Removed components stop receiving updates', async ({ page }) => {
  const [before, after] = await page.evaluate(() => {
    const { listeners } = document.querySelector('reccmp-provider');
    const before = listeners.size;
    document.querySelector('listing-table').remove();
    return [before, listeners.size];
  });
  expect(after).toBe(before - 1);
});
