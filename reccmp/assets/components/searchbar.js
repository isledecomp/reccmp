/** @import { ReccmpInternalState } from '../types' */

import { ReccmpComponent } from '../component';
import { ReccmpQueryEvent } from '../events';

// reccmp-pack-begin
class SearchBar extends ReccmpComponent {
  setup() {
    this.innerHTML = `<input type="search"></input>`;
    const input = /** @type {HTMLInputElement} */ (this.querySelector('input[type=search]'));
    input.addEventListener('input', (evt) => {
      this.dispatchEvent(new ReccmpQueryEvent(/** @type {HTMLInputElement} */ (evt.target).value));
    });
  }

  /** @param {ReccmpInternalState} state */
  update({ query, filterType }) {
    const input = /** @type {HTMLInputElement} */ (this.querySelector('input[type=search]'));
    input.value = query;
    input.placeholder = filterType === 1 ? 'Search for offset or function name...' : 'Search for instruction...';
  }
}

window.customElements.define('search-bar', SearchBar);

// reccmp-pack-end
export default SearchBar;
