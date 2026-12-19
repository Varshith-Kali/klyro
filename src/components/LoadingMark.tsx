import React from 'react';

/** Decorative, indeterminate motion; never represents measured scan progress. */
export function LoadingMark() {
  return <span className="loading-mark" aria-hidden="true">
    <span className="loading-mark__orbit">
      <span className="loading-mark__petal loading-mark__petal--north" />
      <span className="loading-mark__petal loading-mark__petal--east" />
      <span className="loading-mark__petal loading-mark__petal--south" />
      <span className="loading-mark__petal loading-mark__petal--west" />
    </span>
    <span className="loading-mark__core" />
  </span>;
}
