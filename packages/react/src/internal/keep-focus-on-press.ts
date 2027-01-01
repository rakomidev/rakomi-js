import type { MouseEvent } from 'react';

/**
 * Keeps the focus in the text field while a control of the form is pressed. Leaving a field shows or hides the message under
 * it, which moves everything below: the control slides from under the pointer, the release lands beside it, and the click is
 * lost. The click itself, the keyboard and the focus of the fields work as before.
 */
export function keepFocusOnPress(event: MouseEvent): void {
  if ((event.target as Element).closest('button, a, label, input[type="checkbox"]')) event.preventDefault();
}
