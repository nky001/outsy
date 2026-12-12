(() => {
  // The same rules the page describes, evaluated here: a small copy of the idea,
  // not of the product's code.
  const rules = {
    family: { home: {}, workshop: {} },
    contractor: { workshop: { hours: 2 } },
    guest: {},
  };
  const form = document.querySelector("#ask");
  if (form) {
    const out = document.querySelector("#told");
    const houses = [...document.querySelectorAll(".house")];
    const clock = form.elements.hours;
    const label = document.querySelector("#clock");
    let door = "workshop";
    const hm = (m) => (m < 60 ? `${m} min` : `${Math.floor(m / 60)} h${m % 60 ? ` ${m % 60} min` : ""}`);
    const decide = () => {
      const who = form.elements.who.value;
      const offline = form.elements.server.value === "off";
      const minutes = Number(clock.value);
      const rule = rules[who][door];
      const name = `printer.${door}`;
      if (!rule) {
        return who === "contractor"
          ? [false, "Stays shut", `No rule gives contractors ${name}. A guardrail also says they never may, so a rule added by mistake would not get signed.`]
          : [false, "Stays shut", `No rule gives guests ${name}. Being connected is not enough; every service has to be granted.`];
      }
      if (rule.hours && minutes >= rule.hours * 60) {
        return [false, "Access ended", `The two-hour grant is over. ${offline ? "The coordinator is offline and it makes no difference: each node checks the end time itself." : "Nobody had to remember to remove it, and open connections were cut too."}`];
      }
      if (rule.hours) return [true, "Opens", `Connected to ${name}, with ${hm(rule.hours * 60 - minutes)} left on the grant.`];
      return [true, "Opens", `Connected to ${name}. The other building has a printer at the same address, and the name decides which one you get.`];
    };
    const draw = () => {
      label.textContent = Number(clock.value) ? `${hm(Number(clock.value))} later` : "Right now";
      clock.setAttribute("aria-valuetext", label.textContent);
      const [ok, title, why] = decide();
      houses.forEach((h) => {
        const mine = h.dataset.site === door;
        h.setAttribute("aria-pressed", String(mine));
        h.classList.toggle("open", mine && ok);
      });
      out.className = `told ${ok ? "yes" : "no"}`;
      out.querySelector("strong").textContent = title;
      out.querySelector("span").textContent = why;
    };
    houses.forEach((h) => h.addEventListener("click", () => { door = h.dataset.site; draw(); }));
    form.addEventListener("input", draw);
    form.addEventListener("submit", (e) => e.preventDefault());
    draw();
  }

  const tabs = [...document.querySelectorAll("[role=tab]")];
  const show = (t) => tabs.forEach((x) => {
    const on = x === t;
    x.setAttribute("aria-selected", String(on));
    x.tabIndex = on ? 0 : -1;
    document.getElementById(x.getAttribute("aria-controls")).hidden = !on;
  });
  tabs.forEach((t, i) => {
    t.addEventListener("click", () => show(t));
    t.addEventListener("keydown", (e) => {
      const step = { ArrowRight: 1, ArrowLeft: -1 }[e.key];
      if (!step) return;
      const next = tabs[(i + step + tabs.length) % tabs.length];
      show(next);
      next.focus();
    });
  });
  if (tabs.length) show(tabs[0]);
})();
