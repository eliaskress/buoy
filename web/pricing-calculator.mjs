import { monthlyQuote } from "./cloud-pricing.mjs";

const count = document.querySelector("#repository-count");
const result = document.querySelector("#monthly-quote");
const usd = new Intl.NumberFormat("en-US", {
  style: "currency", currency: "USD", maximumFractionDigits: 0,
});

function update() {
  try {
    const quote = monthlyQuote(count.valueAsNumber);
    result.textContent = usd.format(quote.totalCents / 100) + "/month · " +
      quote.additional + " additional repositories (" + usd.format(quote.additionalCents / 100) + "/month)";
  } catch (error) {
    result.textContent = error.message;
  }
}
count.addEventListener("input", update);
update();
