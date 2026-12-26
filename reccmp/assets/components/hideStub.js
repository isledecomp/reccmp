/** @import { ReccmpInternalState } from '../types' */

import { ReccmpComponent } from '../component';
import { ReccmpHideStubEvent } from '../events';

// reccmp-pack-begin
class HideStub extends ReccmpComponent {
  setup() {
    this.innerHTML = `<label><input type="checkbox" />Hide stubs</label>`;
    const checkbox = /** @type {HTMLInputElement} */ (this.querySelector('input[type=checkbox]'));
    checkbox.addEventListener('change', (evt) => {
      this.dispatchEvent(new ReccmpHideStubEvent(/** @type {HTMLInputElement} */ (evt.target).checked));
    });
  }

  /** @param {ReccmpInternalState} state */
  update({ hideStub }) {
    const checkbox = /** @type {HTMLInputElement} */ (this.querySelector('input[type=checkbox]'));
    checkbox.checked = hideStub;
  }
}

window.customElements.define('hide-stub', HideStub);

// reccmp-pack-end
export default HideStub;
