/** @import { ReccmpInternalState } from '../types' */

import { ReccmpComponent } from '../component';

// reccmp-pack-begin
class PageNumberOf extends ReccmpComponent {
  /** @param {ReccmpInternalState} state */
  update({ pageNumber, maxPageNumber }) {
    this.textContent = `Page ${pageNumber + 1} of ${maxPageNumber + 1}`;
  }
}

window.customElements.define('page-number-of', PageNumberOf);

// reccmp-pack-end
export default PageNumberOf;
