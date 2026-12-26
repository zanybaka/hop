// Run on the home page. Seek both deliveries, then restore playback.
() => {
  const diagram = document.querySelector('.diagram');
  if (!diagram?.getClientRects().length) throw Error('Open the home page at full height');
  if (diagram.querySelector('[stroke-dasharray]')) throw Error('Extra dashed trajectory');
  const file = diagram.querySelector('.flight');
  const [laptop, phone] = diagram.querySelectorAll('rect');
  const center = el => {
    const {x, y, width, height} = el.getBoundingClientRect();
    return [x + width / 2, y + height / 2];
  };
  const check = target => {
    const [x, y] = center(file), [tx, ty] = center(target);
    if (Math.hypot(x - tx, y - ty) > 1 || getComputedStyle(file).opacity < .99)
      throw Error('File missed its target or disappeared early');
  };
  const [flight] = file.getAnimations();
  const summit = diagram.querySelector("#summit");
  if (matchMedia('(prefers-reduced-motion: reduce)').matches) {
    if (flight) throw Error('Motion enabled with reduced motion');
    check(summit);
    return 'static';
  }
  if (!flight) throw Error('Missing flight animation');
  const time = flight.currentTime;
  const {duration, endTime} = flight.effect.getComputedTiming();
  try {
    for (const cycle of [0, 1]) {
      flight.currentTime = (cycle + .075) * duration;
      check(laptop);
      flight.currentTime = (cycle + .925) * duration;
      check(phone);
    }
    flight.currentTime = endTime;
    check(summit);
    return 'landed twice';
  } finally {
    flight.currentTime = time;
  }
}
