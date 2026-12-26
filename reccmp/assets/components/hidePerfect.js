/** @import { ReccmpInternalState } from '../types' */

import { ReccmpComponent } from '../component';
import { ReccmpHidePerfectEvent } from '../events';

// reccmp-pack-begin
class HidePerfect extends ReccmpComponent {
  setup() {
    this.innerHTML = `<label><input type="checkbox" />Hide 100% match</label>`;
    const checkbox = /** @type {HTMLInputElement} */ (this.querySelector('input[type=checkbox]'));
    checkbox.addEventListener('change', (evt) => {
      this.dispatchEvent(new ReccmpHidePerfectEvent(/** @type {HTMLInputElement} */ (evt.target).checked));
    });
  }

  /** @param {ReccmpInternalState} state */
  update({ hidePerfect }) {
    const checkbox = /** @type {HTMLInputElement} */ (this.querySelector('input[type=checkbox]'));
    checkbox.checked = hidePerfect;
  }
}

window.customElements.define('hide-perfect', HidePerfect);

// reccmp-pack-end
export default HidePerfect;
