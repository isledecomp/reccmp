/** @import { ReccmpEvent } from './events' */
/** @import { InternalStateCallback } from './types' */

import {
  ReccmpFilterTypeEvent,
  ReccmpHidePerfectEvent,
  ReccmpHideStubEvent,
  ReccmpNextPageEvent,
  ReccmpPageSizeEvent,
  ReccmpPrevPageEvent,
  ReccmpQueryEvent,
  ReccmpRegisterEvent,
  ReccmpSetPageEvent,
  ReccmpShowRecompEvent,
  ReccmpSortColEvent,
  ReccmpToggleExpandedEvent,
} from './events';
import { global_reccmp_data } from './globals';
import { ReccmpState } from './state';

// reccmp-pack-begin
class ReccmpProvider extends window.HTMLElement {
  constructor() {
    super();
    /** @type {ReccmpState} */
    this.reccmp = new ReccmpState(global_reccmp_data);
    /**
     * Callback and unsubscribe functions for connected components.
     * @type {Map<InternalStateCallback, () => void>}
     */
    this.listeners = new Map();

    this.addEventListener(ReccmpRegisterEvent.eventName, (evt) => {
      const callback = /** @type {ReccmpRegisterEvent} */ (evt).value;
      const unsubscribe = () => {
        this.listeners.delete(callback);
      };
      this.listeners.set(callback, unsubscribe);
      callback(this.reccmp.state, unsubscribe);
    });

    this.on(ReccmpHidePerfectEvent, (value) => this.reccmp.setHidePerfect(value));
    this.on(ReccmpHideStubEvent, (value) => this.reccmp.setHideStub(value));
    this.on(ReccmpShowRecompEvent, (value) => this.reccmp.setShowRecomp(value));
    this.on(ReccmpPrevPageEvent, () => this.reccmp.setPageNumber(this.reccmp.state.pageNumber - 1));
    this.on(ReccmpNextPageEvent, () => this.reccmp.setPageNumber(this.reccmp.state.pageNumber + 1));
    this.on(ReccmpSetPageEvent, (value) => this.reccmp.setPageNumber(value));
    this.on(ReccmpQueryEvent, (value) => this.reccmp.setQuery(value));
    this.on(ReccmpFilterTypeEvent, (value) => this.reccmp.setFilterType(value));
    this.on(ReccmpSortColEvent, (value) => this.reccmp.setSortCol(value));
    this.on(ReccmpPageSizeEvent, (value) => this.reccmp.setPageSize(value));
    this.on(ReccmpToggleExpandedEvent, (value) => this.reccmp.toggleExpanded(value));
  }

  /**
   * @template T
   * @param {{ new (value: T): ReccmpEvent<T>, eventName: string }} eventClass
   * @param {(value: T) => void} setState
   */
  on(eventClass, setState) {
    this.addEventListener(eventClass.eventName, (evt) => {
      setState(/** @type {ReccmpEvent<T>} */ (evt).value);
      this.callListeners();
    });
  }

  callListeners() {
    for (const [callback, unsubscribe] of this.listeners) {
      callback(this.reccmp.state, unsubscribe);
    }
  }
}

window.customElements.define('reccmp-provider', ReccmpProvider);

// reccmp-pack-end
export { ReccmpProvider };
