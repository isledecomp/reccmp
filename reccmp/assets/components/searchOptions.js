/** @import { ReccmpInternalState } from '../types' */

import { ReccmpComponent } from '../component';
import { ReccmpFilterTypeEvent } from '../events';

// reccmp-pack-begin
class SearchOptions extends ReccmpComponent {
  setup() {
    this.innerHTML = `
<label><input type="radio" name="filterType" value=1 />Name/address</label>
<label><input type="radio" name="filterType" value=2 />Asm output</label>
<label><input type="radio" name="filterType" value=3 />Asm diffs only</label>`;

    this.querySelectorAll('input[name=filterType]').forEach((element) => {
      const radio = /** @type {HTMLInputElement} */ (element);
      radio.addEventListener('change', () => {
        const value = /** @type {string} */ (radio.getAttribute('value'));
        this.dispatchEvent(new ReccmpFilterTypeEvent(value));
      });
    });
  }

  /** @param {ReccmpInternalState} state */
  update({ filterType }) {
    this.querySelectorAll('input[name=filterType]').forEach((element) => {
      const radio = /** @type {HTMLInputElement} */ (element);
      const value = /** @type {string} */ (radio.getAttribute('value'));
      radio.checked = filterType === parseInt(value, 10);
    });
  }
}

window.customElements.define('search-options', SearchOptions);

// reccmp-pack-end
export default SearchOptions;
