// Run on the home page. Seek multiple cycles, then restore playback.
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
  const summit = diagram.querySelector('#summit');
  if (matchMedia('(prefers-reduced-motion: reduce)').matches) {
    if (flight) throw Error('Motion enabled with reduced motion');
    check(summit);
    return 'static';
  }
  if (!flight) throw Error('Missing flight animation');
  const time = flight.currentTime;
  const {duration, iterations} = flight.effect.getComputedTiming();
  if (iterations !== Infinity) throw Error('Flight does not loop');
  try {
    for (const cycle of [0, 1, 3]) {
      flight.currentTime = (cycle + .075) * duration;
      check(laptop);
      flight.currentTime = (cycle + .38) * duration;
      check(summit);
      flight.currentTime = (cycle + .70) * duration;
      check(phone);
      flight.currentTime += 500;
      check(phone);
    }
    return 'loop with pause';
  } finally {
    flight.currentTime = time;
  }
}
