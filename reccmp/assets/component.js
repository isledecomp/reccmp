/** @import { InternalStateCallback, ReccmpInternalState } from './types' */

import { ReccmpRegisterEvent } from './events';

// reccmp-pack-begin
class ReccmpComponent extends window.HTMLElement {
  #ready = false;
  /** @type {(() => void) | null} */
  #unsubscribe = null;
  /** @type {InternalStateCallback} */
  #onChange = (state, unsubscribe) => {
    this.#unsubscribe = unsubscribe;
    this.update(state);
  };

  /**
   * Called once to create the component HTML.
   */
  setup() {}

  /**
   * Called when the component is added to the page and after each state change.
   * @param {ReccmpInternalState} _state
   */
  update(_state) {}

  connectedCallback() {
    if (!this.#ready) {
      this.#ready = true;
      this.setup();
    }

    this.dispatchEvent(new ReccmpRegisterEvent(this.#onChange));
    // If no provider answered:
    if (!this.#unsubscribe) {
      console.error(`<${this.localName}> must be inside <reccmp-provider>`);
    }
  }

  disconnectedCallback() {
    this.#unsubscribe?.();
    this.#unsubscribe = null;
  }
}

// reccmp-pack-end
export { ReccmpComponent };
