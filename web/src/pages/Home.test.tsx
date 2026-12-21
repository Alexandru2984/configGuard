import { render, screen } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { expect, it } from "vitest";
import { Home } from "./Home";

it("follows each packet to the rule that decides it", async () => {
  render(<Home />);
  const decided = () => document.querySelector(".step-allow")?.textContent;
  expect(decided()).toBe("3allow-vpnallow");
  await userEvent.click(screen.getByRole("radio", { name: "SSH from the internet to the DMZ" }));
  expect(decided()).toBe("1allow-dmz-tcpallow");
  expect(screen.getAllByText("not reached")).toHaveLength(7);
  await userEvent.click(screen.getByRole("radio", { name: /from the DMZ to the internal/ }));
  expect(decided()).toBe("3allow-vpnallow");
});

it("takes the answers from the report", () => {
  render(<Home />);
  expect(screen.getByText(/^Rules 2, 4, 5 and 6\./)).toBeVisible();
  expect(screen.getByText(/^Rules 2, 4, 5, 6 and 8/)).toBeVisible();
});
