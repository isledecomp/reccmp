/** @import { ColumnNames, InternalStateCallback } from './types' */

// reccmp-pack-begin
/**
 * Event subclasses must set `eventName`.
 * @template T
 */
class ReccmpEvent extends Event {
  static eventName = '';
  /** @param {T} value */
  constructor(value) {
    // `new.target` is the event subclass being created.
    super(new.target.eventName, { bubbles: true, composed: true });
    this.value = value;
  }
}

/** @extends {ReccmpEvent<InternalStateCallback>} */
class ReccmpRegisterEvent extends ReccmpEvent {
  static eventName = 'reccmp-register';
}

/** @extends {ReccmpEvent<number>} */
class ReccmpSetPageEvent extends ReccmpEvent {
  static eventName = 'setPage';
}

/** @extends {ReccmpEvent<string>} */
class ReccmpQueryEvent extends ReccmpEvent {
  static eventName = 'setQuery';
}

/** @extends {ReccmpEvent<string>} */
class ReccmpFilterTypeEvent extends ReccmpEvent {
  static eventName = 'setFilterType';
}

/** @extends {ReccmpEvent<boolean>} */
class ReccmpHidePerfectEvent extends ReccmpEvent {
  static eventName = 'setHidePerfect';
}

/** @extends {ReccmpEvent<boolean>} */
class ReccmpHideStubEvent extends ReccmpEvent {
  static eventName = 'setHideStub';
}

/** @extends {ReccmpEvent<boolean>} */
class ReccmpShowRecompEvent extends ReccmpEvent {
  static eventName = 'setShowRecomp';
}

/** @extends {ReccmpEvent<void>} */
class ReccmpPrevPageEvent extends ReccmpEvent {
  static eventName = 'prevPage';
}

/** @extends {ReccmpEvent<void>} */
class ReccmpNextPageEvent extends ReccmpEvent {
  static eventName = 'nextPage';
}

/** @extends {ReccmpEvent<ColumnNames>} */
class ReccmpSortColEvent extends ReccmpEvent {
  static eventName = 'setSortCol';
}

/** @extends {ReccmpEvent<string>} */
class ReccmpPageSizeEvent extends ReccmpEvent {
  static eventName = 'setPageSize';
}

/** @extends {ReccmpEvent<string>} */
class ReccmpToggleExpandedEvent extends ReccmpEvent {
  static eventName = 'toggleExpanded';
}

// reccmp-pack-end
export {
  ReccmpEvent,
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
};
