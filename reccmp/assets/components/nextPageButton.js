/** @import { ReccmpInternalState } from '../types' */

import { ReccmpComponent } from '../component';
import { ReccmpNextPageEvent } from '../events';

// reccmp-pack-begin
class NextPageButton extends ReccmpComponent {
  setup() {
    this.innerHTML = `<button>next</button>`;
    const button = /** @type {HTMLButtonElement} */ (this.querySelector('button'));
    button.addEventListener('click', () => {
      this.dispatchEvent(new ReccmpNextPageEvent());
    });
  }

  /** @param {ReccmpInternalState} state */
  update({ pageNumber, maxPageNumber }) {
    const button = /** @type {HTMLButtonElement} */ (this.querySelector('button'));
    if (pageNumber === maxPageNumber) {
      button.setAttribute('disabled', '');
    } else {
      button.removeAttribute('disabled');
    }
  }
}

window.customElements.define('next-page-button', NextPageButton);

// reccmp-pack-end
export default NextPageButton;
