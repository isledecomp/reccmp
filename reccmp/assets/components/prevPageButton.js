/** @import { ReccmpInternalState } from '../types' */

import { ReccmpComponent } from '../component';
import { ReccmpPrevPageEvent } from '../events';

// reccmp-pack-begin
class PrevPageButton extends ReccmpComponent {
  setup() {
    this.innerHTML = `<button>prev</button>`;
    const button = /** @type {HTMLButtonElement} */ (this.querySelector('button'));
    button.addEventListener('click', () => {
      this.dispatchEvent(new ReccmpPrevPageEvent());
    });
  }

  /** @param {ReccmpInternalState} state */
  update({ pageNumber }) {
    const button = /** @type {HTMLButtonElement} */ (this.querySelector('button'));
    if (pageNumber === 0) {
      button.setAttribute('disabled', '');
    } else {
      button.removeAttribute('disabled');
    }
  }
}

window.customElements.define('prev-page-button', PrevPageButton);

// reccmp-pack-end
export default PrevPageButton;
