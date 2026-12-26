/** @import { ReccmpInternalState } from '../types' */

import { ReccmpComponent } from '../component';

// reccmp-pack-begin
class ResultCount extends ReccmpComponent {
  /** @param {ReccmpInternalState} state */
  update({ results }) {
    this.textContent = String(results.length);
  }
}

window.customElements.define('result-count', ResultCount);

// reccmp-pack-end
export default ResultCount;
