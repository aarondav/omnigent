// Guards which clicks the app may handle and which stay with the browser.
import { expect, it } from "vitest";
import { isPlainPrimaryClick } from "./isPlainPrimaryClick";

it("accepts a plain primary click", () => {
  expect(isPlainPrimaryClick(new MouseEvent("click"))).toBe(true);
});

it.each([
  { button: 1 },
  { button: 2 },
  { ctrlKey: true },
  { metaKey: true },
  { shiftKey: true },
  { altKey: true },
])("leaves a non-primary or modified click alone: %j", (options) => {
  expect(isPlainPrimaryClick(new MouseEvent("click", options))).toBe(false);
});

it("leaves an already handled click alone", () => {
  const event = new MouseEvent("click", { cancelable: true });
  event.preventDefault();
  expect(isPlainPrimaryClick(event)).toBe(false);
});
