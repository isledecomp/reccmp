/** @import { ReccmpInternalState } from '../types' */

import { ReccmpComponent } from '../component';
import { ReccmpShowRecompEvent } from '../events';

// reccmp-pack-begin
class ShowRecomp extends ReccmpComponent {
  setup() {
    this.innerHTML = `<label><input type="checkbox" />Show recomp address</label>`;
    const checkbox = /** @type {HTMLInputElement} */ (this.querySelector('input[type=checkbox]'));
    checkbox.addEventListener('change', (evt) => {
      this.dispatchEvent(new ReccmpShowRecompEvent(/** @type {HTMLInputElement} */ (evt.target).checked));
    });
  }

  /** @param {ReccmpInternalState} state */
  update({ showRecomp }) {
    const checkbox = /** @type {HTMLInputElement} */ (this.querySelector('input[type=checkbox]'));
    checkbox.checked = showRecomp;
  }
}

window.customElements.define('show-recomp', ShowRecomp);

// reccmp-pack-end
export default ShowRecomp;
