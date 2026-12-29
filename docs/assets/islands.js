// All positions are in source pixels. Round once at the drawing boundary so
// the actor, props and background share the same grid at every viewport size.
(async () => {
  const find = selector => document.querySelector(selector);
  const sprites = {};
  for (const name of ['yard', 'trees', 'bot', 'gate', 'home', 'listed', 'unlisted', 'ground', 'plot', 'kit']) {
    sprites[name] = new Image();
    sprites[name].src = 'assets/' + name + '.png';
  }
  await Promise.all(Object.values(sprites).map(image => image.decode()));

  const hero = find('.scene canvas');
  const forest = find('.hero .hills div');
  const pause = find('#pause');
  const reduced = matchMedia('(prefers-reduced-motion: reduce)');
  const ink = '#282935', ivory = '#fff6cf', amber = '#ffb434', mint = '#8cf5bb';
  const { round, sin, cos, PI, abs, floor } = Math;
  const clamp = x => Math.min(1, Math.max(0, x));
  const phase = (t, start, end) => clamp((t - start) / (end - start));
  const ease = x => x * x * (3 - 2 * x);
  const arc = x => 4 * x * (1 - x);
  const dark = () => find('#theme').getAttribute('aria-pressed') === 'true';

  // Every scene is drawn at its source size and then enlarged by a whole
  // number, so that all its pixels stay equally large at any width.
  const buffers = new Map();
  let pen, sheet;
  function begin(canvas) {
    if (!buffers.has(canvas)) {
      const buffer = document.createElement('canvas');
      buffer.width = canvas.width;
      buffer.height = canvas.height;
      buffers.set(canvas, buffer);
    }
    sheet = canvas;
    pen = buffers.get(canvas).getContext('2d');
    pen.imageSmoothingEnabled = false;
    pen.clearRect(0, 0, buffers.get(canvas).width, buffers.get(canvas).height);
  }

  function finish() {
    const buffer = buffers.get(sheet);
    const scale = Math.max(1, Math.min(6, Math.ceil(sheet.clientWidth * devicePixelRatio / buffer.width - .02)));
    if (sheet.width !== buffer.width * scale) {
      sheet.width = buffer.width * scale;
      sheet.height = buffer.height * scale;
    }
    const screen = sheet.getContext('2d');
    screen.imageSmoothingEnabled = false;
    screen.clearRect(0, 0, sheet.width, sheet.height);
    screen.drawImage(buffer, 0, 0, sheet.width, sheet.height);
  }

  function box(x, y, w, h, color) {
    pen.fillStyle = color;
    pen.fillRect(round(x), round(y), round(w), round(h));
  }

  function frame(x, y, w, h, color) {
    box(x, y, w, h, ink);
    box(x + 1, y + 1, w - 2, h - 2, color);
  }

  function stamp(sprite, x, y) {
    pen.drawImage(sprites[sprite], round(x), round(y));
  }

  function spark(x, y, r, color) {
    box(x - r, y, 1 + 2*r, 1, color);
    box(x, y - r, 1, 1 + 2*r, color);
  }

  function cloud(x, y, size = 1) {
    const color = dark() ? '#395e68' : '#cce7df';
    for (const [dx, dy, w, h] of [[0,8,34,3],[4,5,25,5],[10,2,14,5],[14,0,7,4],[36,9,3,2]]) {
      box(x + dx*size, y + dy*size, w*size, h*size, color);
    }
  }

  function parcel(x, y) {
    frame(x, y, 22, 18, '#bb632f');
    box(x+1, y+1, 20, 4, '#ffe099');
    box(x+1, y+6, 16, 10, '#f59940');
    box(x+8, y+1, 5, 16, '#ffebae');
    box(x+8, y+5, 5, 1, '#d49b68');
    frame(x+2, y+8, 5, 5, ivory);
  }

  // Assemble the head, body, hands and feet from the original robot.
  function robot(x, y, { look = 0, blink = false, step = 0, lift = 0, shrug = false, second = false, mood = '' } = {}) {
    x = round(x);
    y = round(y);
    box(x + 1, y + 44, 42, 6, '#19392650');
    const part = (sx, sy, w, h, dx, dy) =>
      pen.drawImage(second ? sprites.kit : sprites.bot, sx + (second ? 38 : 0), sy, w, h, x + round(dx), y + round(dy), w, h);
    part(10, 43, 9, 5, 10, 43 - Math.max(step, 0));
    part(25, 43, 9, 5, 25, 43 + Math.min(step, 0));
    y -= round(abs(step)*.53);
    part(9, 31, 26, 13, 9, 31);
    for (const side of [-1, 1]) {
      const hand = side < 0 ? 3 : 33;
      if (shrug) {
        const palm = x + (side < 0 ? -4 : 40);
        frame(palm, y+29, 8, 8, '#ff7e28');
        box(palm + 1, y+29, 6, 2, ink);
        frame(palm - 1, y+25, 10, 4, '#727886');
        frame(x+hand, y+33, 8, 5, '#d25224');
      } else {
        part(hand, 32, 8, 10, hand, 32 - (side < 0 ? lift : Math.max(0, step)));
      }
    }
    const dx = Math.sign(look);
    const dy = shrug ? 2 : lift > 2 ? -1 : 0;
    part(0, 0, 44, 32, dx, dy);
    box(x+dx+10, y+dy+17, 20, 7, ink);
    for (const eye of [13,24]) {
      const ex = x+dx+eye+look, ey = y+dy;
      if (mood === 'angry') {
        const inner = eye < 20 ? 1 : 0;
        box(ex-1, ey+19, 5, 4, '#ff5a3c');
        box(ex-1 + (inner ? 0 : 3), ey+19, 2, 1, ink);
        box(ex-1 + (inner ? 3 : 0), ey+18, 2, 1, ink);
      } else if (mood === 'dizzy') {
        for (let i = 0; i < 5; i++) {
          box(ex-1+i, ey+18+i, 1, 1, ivory);
          box(ex+3-i, ey+18+i, 1, 1, ivory);
        }
      } else box(ex, ey+(blink ? 21 : 18), 3, blink ? 1 : 6, ivory);
    }
  }

  function grove(wind) {
    // The tops bend more than the branches at the foot of each pine.
    for (let y = 12; y < 78; y += 4) {
      const sway = round(wind * (74-y) / 35);
      pen.drawImage(sprites.trees, 0, y, 200, 4, sway, y, 200, 4);
    }
  }

  function bubble(x, y, glyph) {
    frame(x+2,y,17,20,ivory);
    box(x,y+2,21,16,ink);
    box(x+1,y+2,19,16,ivory);
    box(x+5,y+20,4,2,ink);
    box(x+5,y+19,3,2,ivory);
    box(x+4,y+21,2,2,ink);
    box(x+9,y+14,3,3,ink);
    if (glyph === '?') {
      box(x+6,y+3,8,3,ink);
      box(x+5,y+5,3,2,ink);
      box(x+12,y+5,3,5,ink);
      box(x+9,y+9,4,3,ink);
    } else {
      box(x+9,y+3,3,9,'#cc421b');
    }
  }

  function terminal(t, working) {
    frame(61, 63, 22, 15, '#17354a');
    frame(62, 77, 26, 4, '#8d9fa6');
    const lines = working ? 1 + floor(t*4)%3 : 2;
    for (let i = 0; i < lines; i++) box(64,66+i*3, [10,6,12][i],1,mint);
    if (working) {
      if (sin(t*8) > 0) box(72,72,4,2,ivory);
      const typing = sin(t*16);
      frame(80,73+typing,7,5,'#ff8d28');
      box(81,74+typing,4,1,amber);
    }
  }

  // The start scene. The big yard, the second yard and the owner's house are
  // drawn from the far one to the near one. Each part of the story has its own
  // clock, so that the still picture can show all three at once.
  const LOOP = 18;
  const big = { x: -4, y: 62, half: 80, back: 17, front: 59 };
  const small = { x: 92, y: 110, half: 60, back: 27, front: 49 };
  const house = { x: 134, y: 5 };

  function rail(yard, from, to, top, dx = 0, dy = 0) {
    const falls = to > from;
    const x = falls ? from : to;
    pen.drawImage(sprites.kit, falls ? 10 : 24, 0, 13, 41,
      yard.x + x + 4 + dx, yard.y + top - (falls ? 0 : 10) + dy, 13, 41);
  }

  function post(yard, x, top, dx = 0, dy = 0) {
    pen.drawImage(sprites.kit, 0, 0, 9, 25, yard.x + x - 4 + dx, yard.y + top + dy, 9, 25);
  }

  function backFence(yard, opening) {
    for (const side of [-1, 1]) {
      for (let d = 0; d < yard.half; d += 20) {
        const x = 100 + side*d;
        if (opening && side > 0 && (d === 20 || d === 40)) continue;
        if (side > 0) rail(yard, x, x + 20, yard.back + d/2);
        else rail(yard, x, x - 20, yard.back + d/2 + 10);
      }
    }
    for (let d = yard.half - 20; d >= 0; d -= 20) {
      for (const side of [-1, 1]) {
        if (opening && side > 0 && d === 40) continue;
        post(yard, 100 + side*d, yard.back + d/2);
      }
    }
  }

  // `shake` moves the left side, but not its corner posts.
  function frontFence(yard, shake = 0) {
    const left = 100 - yard.half, right = 100 + yard.half;
    const push = x => x > left && x < 100 ? -round(shake) : 0;
    for (let d = 0; d < yard.half; d += 20) {
      const top = yard.front + d/2;
      const hit = push(left + d + 10);
      rail(yard, left + d, left + d + 20, top, hit, round(-hit/2));
      rail(yard, right - d, right - d - 20, top + 10);
    }
    for (let d = 0; d <= yard.half; d += 20) {
      const top = yard.front + d/2;
      const hit = push(left + d);
      post(yard, left + d, top, hit, round(-hit/2));
      if (d < yard.half) post(yard, right - d, top);
    }
  }

  // Two leaves between the posts of the big yard. Open, they swing outwards.
  function gate(open) {
    const leaf = (x, y, slope, length) => {
      for (let i = 0; i < length; i++) {
        const top = y + i*slope;
        for (const dy of [7, 15]) {
          box(x+i, top+dy-1, 1, 5, ink);
          box(x+i, top+dy, 1, 3, '#ffe0a0');
        }
      }
      for (let i = 1; i < length-1; i += 5) {
        frame(x+i, y+i*slope+5, 4, 17, '#ffcf7c');
        box(x+i+1, y+i*slope+6, 1, 14, '#fff0c4');
      }
    };
    const { x, y } = big;
    if (open < .5) {
      leaf(x+124, y+29, .5, 16);
      leaf(x+140, y+37, .5, 16);
      frame(x+138, y+46, 5, 5, mint);
    } else {
      leaf(x+123, y+27, -.5, 11);
      leaf(x+156, y+44, -.5, 11);
    }
  }

  function person(x, y, { step = 0, look = 0 } = {}) {
    x = round(x);
    y = round(y);
    const part = (sy, h, dx = 0, dy = 0, sx = 0, w = 14) =>
      pen.drawImage(sprites.kit, 84+sx, sy, w, h, x+sx+dx, y+sy+dy, w, h);
    box(x, y+25, 14, 3, '#19392650');
    part(20, 7, 0, -Math.max(0, step), 0, 7);
    part(20, 7, 0, Math.min(0, step), 7, 7);
    const bob = abs(step) > 1 ? -1 : 0;
    part(11, 9, 0, bob);
    part(0, 11, look, bob);
  }

  function badge(x, y, good) {
    const color = good ? '#1f7a5c' : '#c63f2a';
    for (const [i, w] of [7,11,13,15,15,17,17,17,17,17,17,15,15,13,11,7].entries()) {
      box(x + (17-w)/2 - 1, y+i, w+2, 1, ink);
      if (i && i < 15) box(x + (17-w)/2, y+i, w, 1, color);
    }
    if (good) {
      for (let i = 0; i < 4; i++) box(x+3+i, y+7+i, 3, 2, ivory);
      for (let i = 0; i < 7; i++) box(x+7+i, y+9-i, 2, 3, ivory);
    } else {
      for (let i = 0; i < 7; i++) {
        box(x+4+i, y+4+i, 3, 1, ivory);
        box(x+4+i, y+10-i, 3, 1, ivory);
      }
    }
  }

  // The commits as a paper that opens above the parcel.
  function paper(x, y, open, scan) {
    const h = round(54*open);
    if (h < 4) return;
    pen.save();
    pen.beginPath();
    pen.rect(x-4, y+54-h, 54, h+3);
    pen.clip();
    frame(x, y, 44, 54, ivory);
    frame(x-3, y, 50, 6, '#e6b872');
    box(x+5, y+10, 21, 3, ink);
    for (let i = 0; i < 6; i++) {
      const line = y+18+i*5;
      const minus = i === 1 || i === 4;
      const color = minus ? '#b5462c' : '#297f6a';
      if (scan > i/6 && scan < 1) box(x+3, line-2, 38, 5, '#ffe7a0');
      box(x+5, line, 5, 1, color);
      if (!minus) box(x+7, line-2, 1, 5, color);
      box(x+13, line, [23,14,25,19,11,21][i], 2, color);
    }
    pen.restore();
  }

  function worker(t, busy, second) {
    return {
      look: -2, second,
      lift: busy ? 2 + 2*sin(t*18) : 0,
      blink: [1.1, 3.2, 8.7, 11.6, 14.4, 17.2].some(at => t >= at && t < at+.14)
    };
  }

  function drawYards(work, trouble, home, time = work) {
    begin(hero);
    const cycle = time*2*PI/LOOP;
    if (dark()) {
      for (const [x,y,r] of [[22,30,1],[70,12,0],[104,40,0],[128,8,1],[48,62,0],[10,96,0],[268,140,1],[132,60,0],[276,20,0]]) {
        spark(x, y, sin(cycle*4 + x) > .2 ? r : 0, '#7fa39f');
      }
    }
    cloud(12 + 6*sin(cycle), 42 + cos(cycle));
    cloud(44 - 6*sin(cycle), 8, .75);
    cloud(6 + 5*cos(cycle), 214, .7);

    // The house. Its door opens for the owner.
    const walksOut = ease(phase(home, 11.7, 13.1));
    const walksIn = ease(phase(home, 15.7, 17.3));
    const out = home >= 11.5 && home < 17.45;
    for (let i = 0; i < 3; i++) {
      const s = (time*.5 + i)%3;
      box(house.x + 88 + s*4, house.y + 2 - s*5, 5-s, 3, dark() ? '#65928c' : '#adcac2');
    }
    stamp('home', house.x, house.y);
    if (home > 11.4 && home < 12.1 || home > 16.9 && home < 17.5) {
      box(house.x+56, house.y+58, 9, 19, '#20262f');
      box(house.x+57, house.y+60, 3, 17, '#ffcf7c');
    }
    pen.drawImage(sprites.kit, 99, 0, 74, 46, big.x + 136, big.y + 28, 74, 46);

    // The owner waits at the gate, reads, and carries the work home.
    const reads = home > 13.1 && home < 15.7;
    const open = ease(phase(home, 13.2, 13.7)) * (1 - ease(phase(home, 15.3, 15.6)));
    const place = walksOut - walksIn;
    const step = place > 0 && place < 1 ? 3*sin(home*13) : 0;
    // From the door down to the bridge, then along its middle.
    const path = clamp(place/.2), deck = clamp((place-.2)/.8);
    const px = house.x + 53 - 3*path - 38*deck;
    const py = house.y + 54 + 12*path + 19*deck;
    const carried = home >= 15.6;
    const mine = () => {
      if (!out) return;
      person(px, py, { step, look: reads ? -1 : 0 });
      if (carried) {
        const y = py + 13 - (abs(step) > 1 ? 1 : 0);
        frame(px-1, y, 16, 12, '#f59940');
        box(px, y+1, 14, 3, '#ffe099');
        box(px+5, y+1, 4, 10, '#ffebae');
      }
    };
    mine();

    stamp('ground', big.x, big.y);
    // The trees stand on the left here, so that the gate is free.
    const wind = .8*sin(cycle*3) + .36*sin(cycle*5);
    const trees = (sx, sw, dx, dy) => {
      for (let y = 12; y < 82; y += 4) {
        const sway = round(wind*(74-y)/35);
        pen.drawImage(sprites.trees, sx, y, sw, 4, big.x+sx+dx+sway, big.y+y+dy, sw, 4);
      }
    };
    backFence(big, true);
    const swing = phase(home, 15.35, 15.5) * (1 - phase(home, 16.4, 16.5));
    gate(swing);
    post(big, 120, 27);
    post(big, 160, 47);
    trees(126, 52, -104, 2);

    // The first agent works, then carries its commit to the gate.
    const go = ease(phase(work, 12.1, 13));
    const back = ease(phase(work, 15.9, 16.9));
    const at = go - back;
    const busy = work < 3.5 || work > 5.1 && work < 11.9 || work > 17;
    const done = phase(work, 3.6, 4.2);
    const glance = work > 7.7 && work < 8.6;
    const pose = worker(work, busy && !glance);
    if (glance) pose.look = 2;
    if (!busy) pose.look = at > .9 ? 1 : done && work < 5 ? 2 : at > 0 ? 2*Math.sign(1 - 2*phase(work, 15.8, 16)) : -2;
    if (at > 0 && at < 1) pose.step = 5*sin(work*14);
    if (work > 3.6 && work < 4.9 || go > 0 && go < 1) pose.lift = 5;
    const rx = big.x + 78 + 8*at, ry = big.y + 42 - 6*at;
    const made = phase(home, 3.6, 4.2);
    const box2 = home >= 12 ? ease(phase(home, 12.1, 13)) : 0;
    const gx = big.x + 118 + 11*box2 - 25*(1-ease(made));
    const gy = big.y + 76 - 15*box2 - 14*arc(made) - 4*arc(box2);
    robot(rx, ry, pose);
    pen.save();
    pen.translate(big.x, big.y + 1);
    terminal(work, busy);
    pen.restore();
    // What stands at the gate follows the clock of the way home.
    const ready = home > 3.6 && home < 15.6;
    if (ready) parcel(gx, gy);
    if (home > 4.1 && home < 5) {
      for (let i = 0; i < 4; i++) {
        const angle = i*PI/2 + home*2;
        spark(gx+11+19*cos(angle), gy+8+15*sin(angle), 2, ivory);
      }
    }
    frontFence(big);
    pen.drawImage(sprites.gate, 50, 77, 25, 18, big.x+50, big.y+77, 25, 18);
    if (busy) box(big.x+65, big.y+88, 6, 1, sin(9*work) > 0 ? mint : '#789497');

    // The second agent runs at its fence three times.
    stamp('plot', small.x + 20, small.y + 36);
    backFence(small);
    const angry = trouble > 5.6 && trouble < 10.3;
    const dizzy = trouble >= 10.3 && trouble < 11.5;
    let run = 0, shake = 0, struck = 0;
    for (const at of [7, 8.2, 9.4]) {
      run = Math.max(run, ease(phase(trouble, at-.5, at)) * (1 - ease(phase(trouble, at+.12, at+.6))*(at === 9.4 ? 1 : .6)));
      const since = trouble - at;
      if (since >= 0 && since < .8) {
        shake = 3*(1 - since/.8)*cos(since*22);
        struck = 1 - since/.8;
      }
    }
    if (trouble > 7 && trouble < 9.4) run = Math.max(run, .4);
    const calm = trouble < 4.8 || trouble > 11.6;
    const bx = small.x + 80 - 24*run, by = small.y + 34 + 8*run;
    const second = calm ? worker(trouble*1.07, true, true) : {
      second: true, mood: angry ? 'angry' : dizzy ? 'dizzy' : '',
      look: angry ? -1 : dizzy ? 0 : trouble < 5.2 ? 2 : -2,
      step: angry && trouble > 6.4 ? 4*sin(trouble*26) : 0,
      lift: angry ? 4 + 2*sin(trouble*24) : 0
    };
    pen.save();
    pen.translate(small.x - 1, small.y - 6);
    terminal(trouble*1.07, calm);
    pen.restore();
    robot(bx, by, second);
    if (dizzy) {
      for (let i = 0; i < 3; i++) {
        const angle = trouble*5 + i*2*PI/3;
        spark(bx+21+20*cos(angle), by+2+5*sin(angle), 2, '#ffd34f');
      }
    }
    frontFence(small, shake);
    if (struck) {
      for (let i = 0; i < 7; i++) {
        const angle = i*.9 + 1.4;
        const r = 8 + 20*(1-struck);
        spark(small.x+66+r*cos(angle)*1.2, small.y+78+r*sin(angle)*.8, struck > .5 ? 2 : 1, i%2 ? '#ffd34f' : '#ff8a3c');
      }
    }
    if (trouble > 5.5 && trouble < 6.6) bubble(bx+36, by-14, '!');
    const refused = phase(trouble, 7, 7.2) * (1 - phase(trouble, 11.3, 11.5));
    if (refused) badge(small.x+44 - round(shake), small.y+78 + round(6*(1-refused)), false);

    // The paper lies in front of everything while the owner reads it.
    if (reads) {
      const wx = big.x + 92, wy = big.y - 44;
      paper(wx, wy, open, phase(home, 13.7, 14.7));
      if (home > 14.7 && open > .9) badge(wx+34, wy+42 - round(3*(1-phase(home, 14.7, 14.85))), true);
    }
    if (home > 17.3) {
      for (const [dx,dy,r] of [[50,44,3],[78,50,2],[62,38,2]]) spark(house.x+dx, house.y+dy-round(6*phase(home,17.3,18)), r, '#ffd34f');
    }
    finish();
  }
  const drawHero = t => drawYards(t, t, t);
  // A yard at work, one held by its fence, and a commit under review.
  const drawStill = () => drawYards(2.2, 9.42, 15, 2);

  function folder(x, y) {
    frame(x, y, 27, 19, '#cb7336');
    frame(x+1, y-3, 12, 5, '#f4ac44');
    frame(x+4, y, 19, 14, ivory);
    for (const dy of [2,5]) box(x+7,y+dy,12,1,'#72859c');
    frame(x, y+6, 27, 13, '#ffb739');
    box(x+1, y+7, 25, 2, '#ffea91');
    box(x+4, y+11, 7, 3, ivory);
  }

  function bridge(length) {
    for (let i = 0; i < round(length*11); i++) {
      const x = 169 + i*6, y = 135 - i*4;
      frame(x,y,8,15,'#ac5937');
      box(x+1,y+1,6,10, i%2 ? '#ffba58' : '#ef9143');
      box(x+1,y+1,6,2,'#ffe598');
      box(x+3,y+8,2,1,ink);
      if (i%3 === 0) frame(x,y-6,4,9,'#ef9143');
    }
  }

  function table(open) {
    for (const x of [169,211]) frame(x,136,6,17,'#9e5032');
    frame(164,122,58,17,'#a04a2d');
    box(165,123,56,10,'#ffbd60');
    box(165,123,56,2,ivory);
    if (open <= 0) return;
    // Unpack the report from the parcel. The risks come into view first.
    const h = round(54 * open);
    pen.save();
    pen.beginPath();
    pen.rect(166, 125-h, 54, h+6);
    pen.clip();
    const y = 125-h;
    frame(173,y,39,55,ivory);
    frame(170,y,45,6,'#e6b872');
    frame(177,y+9,31,10,'#1f7a5c');
    for (const [dx,dy] of [[0,2],[1,3],[2,2],[3,1]]) box(180+dx,y+11+dy,1,2,ivory);
    box(186,y+13,19,2,ivory);
    for (let i = 0; i < 5; i++) {
      const line = y+23+5*i;
      const color = i%3 ? '#297f6a' : '#b5462c';
      box(177,line,4,1,color);
      if (i%3) box(178,line-1,1,3,color);
      box(184,line,20-(i%3)*4,2,color);
    }
    pen.restore();
    frame(175,123,35,9,'#cf7233');
    box(176,124,33,2,'#ffbf62');
  }

  function drawStory(canvas, position) {
    begin(canvas);
    const chapter = Math.min(3, floor(position));
    const u = position - chapter;
    // The review and the landing share one picture, so nothing moves between them.
    const arrival = chapter === 1 || chapter === 2 ? ease(phase(u,0,.1)) : 1;
    const departure = chapter < 2 ? ease(phase(u,.9,1)) : 0;
    const shift = round(155*(1-arrival+departure));
    cloud(12+18*sin(position*PI),45,.75);
    cloud(72+14*cos(position*PI),11);
    cloud(270-14*sin(position*PI),143,.8);
    cloud(167-30*cos(position*PI),210,.62);

    if (chapter === 1) {
      stamp('listed',208+shift,13);
      stamp('unlisted',224+shift,124);
    } else {
      stamp('home',180+shift,4);
      folder(198+shift,70);
      for (let i = 0; i < 3; i++) {
        const s = (position*3 + i)%3;
        box(268+shift+s*4, 12-s*5, 5-s, 3, dark() ? '#65928c' : '#adcac2');
      }
    }

    pen.save();
    pen.translate(0,66);
    stamp('yard',0,0);
    grove(sin(position*PI*3));
    const reach = chapter === 3 ? 1 : chapter === 2 ? ease(phase(u,.07,.25)) : 0;
    robot(71+27*reach,42+9*reach, {look:2,step:sin(4*PI*reach)*4});
    stamp('gate',0,0);
    pen.restore();

    if (chapter === 0) {
      const p = ease(phase(u,.22,.77));
      const x = 198-85*p, y = 70+64*p-65*arc(p);
      if (p > 0 && p < 1) {
        for (let i = 1; i <= 5; i++) {
          const q = Math.max(0,p-i*.045);
          spark(211-85*q,80+64*q-65*arc(q),i%2+1,'#eba431');
        }
      }
      if (p > 0) folder(x,y);
    } else if (chapter === 1) {
      bridge(phase(u,.1,.33)*(1-departure));
      const p = ease(phase(u,.33,.59));
      if (u > .31 && !departure) parcel(232-118*p,73+61*p-abs(sin(p*4*PI))*4);
      const q = phase(u,.57,.89);
      if (q > 0 && q < 1) {
        const x = 140+73*arc(q*.86);
        const y = 142+116*q*q-13*arc(q);
        frame(x,y,15,11,ivory);
        for (let i = 0; i < 6; i++) {
          box(x+2+i,y+2+i,1,1,ink);
          box(x+12-i,y+2+i,1,1,ink);
        }
      }
    } else {
      const landing = chapter === 3;
      const inspect = landing ? 1 - ease(phase(u,.06,.18)) : ease(phase(u,.42,.56));
      const move = landing ? 1 : ease(phase(u,.26,.4));
      const land = landing ? ease(phase(u,.22,.46)) : 0;
      if (landing || u > .08) {
        table(inspect);
        if (inspect < .2) {
          parcel(127+54*move+45*land,137-29*move-33*land-11*arc(move)-8*arc(land));
        }
        if (land === 1) {
          const rise = round(3*ease(phase(u,.46,.54)));
          badge(238,58-rise,true);
          for (const [x,y] of [[222,70],[262,66],[232,48]]) spark(x,y-rise,2,'#ffd34f');
        }
      }
    }
    finish();
  }

  const stage = find('.stage canvas');
  const chapters = [...document.querySelectorAll('.chapter')];
  const scenes = chapters.map(section => section.querySelector('canvas'));
  const story = find('.story');
  const mobile = matchMedia('(max-width: 880px), (max-height: 540px)');
  // Desktop progress is the viewport centre measured in chapters. Smaller
  // screens have their own stages, played from the side they enter from.
  const progress = [.1,.1,.1,.1];
  const direction = [1,1,1,1];

  let previous = -1;

  function updateStory(dt) {
    if (mobile.matches) {
      scenes.forEach((canvas, i) => {
        if (!visible.has(canvas)) return;
        const rect = canvas.getBoundingClientRect();
        if (rect.top > innerHeight - rect.height*.3) return;
        const next = Math.max(.1, Math.min(.89, progress[i]+direction[i]*dt/5));
        drawStory(canvas,i+next);
        if (progress[i] === next) return;
        progress[i] = next;
        request();
      });
    } else if (visible.has(stage)) {
      const bounds = story.getBoundingClientRect();
      const position = clamp((innerHeight/2-bounds.top)/bounds.height)*4;
      if (position === previous) return;
      previous = position;
      drawStory(stage,position);
      const active = Math.min(3, floor(position));
      chapters.forEach((section,i) => section.classList.toggle('current',i === active));
    }
  }

  const game = find('.console canvas');
  const display = find('.display');
  const choices = find('.controls dl');
  const menu = document.createElement('div');
  menu.className = 'menu';
  const actions = [...choices.querySelectorAll('dt')];
  let attempt = 0, elapsed = 2;

  function denied(x, y) {
    frame(x-9,y-9,19,19,'#b83926');
    for (let i = -5; i <= 5; i++) {
      box(x+i-1,y+i,3,2,ivory);
      box(x+i-1,y-i,3,2,ivory);
    }
  }

  function drawAttempt() {
    begin(game);
    for (const [x,y] of [[11,86],[186,15],[231,144],[78,25],[40,143],[206,167]]) {
      spark(x,y,2,'#7da69e');
    }
    const side = attempt === 0 || attempt === 4 ? -1 : 1;
    const walk = ease(phase(elapsed,0,.78));
    const hit = arc(phase(elapsed,.95,1.26));
    const reach = ease(phase(elapsed,.54,1.04));
    const bounce = arc(phase(elapsed,1.04,1.8));
    pen.save();
    pen.translate(35,13);
    stamp('yard',0,0);
    grove(.5*hit);
    robot(78 + side*((attempt === 3 ? 2 : 23)*walk-3*hit),42+11*walk-4*hit,{
      look: side*2, step: sin(walk*PI*4)*5, lift: reach*4, blink: hit > .7
    });
    if (attempt === 3) {
      for (let i = 0; i < 6; i++) {
        const u = ease(phase(elapsed, i*.16, i*.16+.31));
        if (u > 0) {
          const x = 126+i%2*6;
          const y = 73-i*7-46*(1-u);
          frame(x,y,27,10,'#7f9fa6');
          box(x+2,y+2,22,2,ivory);
          box(x+4,y+6,4,2,i === 5 ? '#f5915a' : mint);
        }
      }
    }
    stamp('gate',0,0);
    pen.restore();

    if (attempt === 0) {
      frame(21,26,27,32,ivory);
      for (let i=0; i<4; i++) box(26,32+5*i,16-2*i,2,'#729bb0');
      if (reach) {
        const x = 94-39*reach+13*hit;
        const y = 95-32*reach+7*hit;
        for (let i=0;i<10;i++) box(x+i+5,y+i+6,5,4,ink);
        frame(x-9,y-9,19,19,'#77b5c2');
        box(x-6,y-6,10,3,ivory);
      }
    } else if (attempt === 1) {
      for (let i=0;i<3;i++) {
        frame(224,22+i*12,34,12,'#677896');
        box(227,26+i*12,19,4,ink);
        box(250,26+i*12,4,4,amber);
      }
      if (reach) {
        const x = 165+42*reach-21*bounce;
        const y = 94-38*reach+24*bounce;
        frame(x,y,14,10,ivory);
        for (let i=0;i<6;i++) box(x+1+i,y+1+i,2,1,'#354e6c');
      }
    } else if (attempt === 2) {
      folder(219,39);
      frame(232,44,12,14,ivory);
      frame(235,47,6,10,ink);
      frame(229,51,18,13,amber);
      box(237,55,3,6,ink);
      if (reach) {
        const x = 174+34*reach-8*hit;
        const y = 106-34*reach+9*hit;
        for (let i=0;i<18;i++) box(x+i,y-i,5,5,amber);
        box(x+17,y-17,5,5,'#ea7450');
        box(x,y+4,3,2,ink);
      }
    } else if (attempt === 4) {
      frame(9,23,46,32,'#517481');
      box(12,26,40,23,ink);
      for (let i=0;i<3;i++) {
        box(15,30+i*6,4,3,mint);
        box(22,30+i*6,21-i*3,3,'#507582');
      }
      box(28,55,8,4,'#7895a1');
      box(20,59,24,2,'#7895a1');
      if (reach) {
        for (let i=0;i<31;i++) box(91-i*reach,84-i*.49*reach,5,9,'#375989');
        frame(86-27*reach,78-14*reach,9,18,'#95dfe6');
      }
    }
    if (elapsed >= 1.04) {
      const [x,y] = [[50,52],[220,60],[216,62],[184,39],[55,54]][attempt];
      denied(x,y-3*bounce);
    }
    finish();
  }

  function select(index, animate = true) {
    attempt = index;
    elapsed = animate && !stopped() ? 0 : 2;
    for (const [i, button] of [...menu.children].entries()) {
      button.setAttribute('aria-pressed', i === attempt);
    }
    const result = actions[index].nextElementSibling;
    display.querySelector('[role=status]').replaceChildren(
      ...Array.from(result.childNodes, node => node.cloneNode(true))
    );
    drawAttempt();
    request();
  }

  actions.forEach((action, index) => {
    const button = document.createElement('button');
    button.append(...Array.from(action.childNodes, node => node.cloneNode(true)));
    button.onclick = () => select(index);
    menu.append(button);
  });
  choices.replaceWith(menu);

  // The three sentences below the scene say what happens in it. Each one is
  // also a button that brings its part of the story.
  const beats = [...document.querySelectorAll('.beats li')];
  const starts = [0, 5.4, 11.5], ends = [5.4, 11.5, LOOP];
  let told = -2;
  function tell(t) {
    const now = t < 0 ? -1 : t < starts[1] ? 0 : t < starts[2] ? 1 : 2;
    if (now >= 0) beats[now].style.setProperty('--told', ((t-starts[now])/(ends[now]-starts[now])).toFixed(3));
    if (now === told) return;
    told = now;
    beats.forEach((beat, i) => beat.classList.toggle('now', i === now));
  }
  // While the scene plays, no part is marked for a screen reader. Only the
  // visitor changes the mark, by choosing a part or by stopping the scene.
  function mark() {
    beats.forEach((beat, i) => {
      if (stopped() && i === told) beat.firstElementChild.setAttribute('aria-current', 'true');
      else beat.firstElementChild.removeAttribute('aria-current');
    });
  }
  beats.forEach((beat, i) => {
    const button = document.createElement('button');
    button.append(...beat.childNodes);
    button.onclick = () => {
      // Without motion, show the moment that says most.
      time = stopped() ? [2.2, 9.42, 15][i] : starts[i];
      drawHero(time);
      tell(time);
      mark();
      last = 0;
      request();
    };
    beat.append(button);
  });

  // A command types itself once, when its step is read for the first time.
  const typing = new IntersectionObserver(entries => {
    for (const entry of entries) {
      if (!entry.isIntersecting) continue;
      entry.target.classList.add('typed');
      typing.unobserve(entry.target);
    }
  }, { rootMargin: '0px 0px -18% 0px' });
  document.querySelectorAll('.shell').forEach(shell => typing.observe(shell));

  const visible = new Set();
  let last = 0, time = 0, pending = 0, lowered = 0;
  const stopped = () => reduced.matches || pause.getAttribute('aria-pressed') === 'true';

  // Queue one paint at most. Only scenes with unfinished motion request
  // another frame. Desktop scrolling and theme changes wake idle scenes.
  function request() {
    if (!pending && !document.hidden) pending = requestAnimationFrame(tick);
  }

  function tick(now) {
    pending = 0;
    const dt = last ? Math.min((now - last)/1000, .05) : 0;
    last = now;
    if (stopped() || document.hidden) return;
    if (visible.has(forest)) {
      const offset = round(Math.min(scrollY * .04, 30));
      if (offset !== lowered) forest.style.transform = 'translateY(' + offset + 'px)';
      lowered = offset;
    }
    updateStory(dt);
    if (visible.has(game) && elapsed < 2) {
      elapsed += dt;
      drawAttempt();
      request();
    }
    if (visible.has(hero)) {
      time = (time + dt) % LOOP;
      drawHero(time);
      tell(time);
      request();
    }
  }

  const observer = new IntersectionObserver(entries => {
    for (const entry of entries) {
      if (entry.isIntersecting) visible.add(entry.target);
      else {
        visible.delete(entry.target);
        const index = scenes.indexOf(entry.target);
        if (index >= 0 && entry.boundingClientRect.height) {
          const above = entry.boundingClientRect.bottom <= 0;
          direction[index] = above ? -1 : 1;
          progress[index] = above ? .89 : .1;
        }
      }
    }
    request();
  });
  observer.observe(game);
  observer.observe(stage);
  scenes.forEach(canvas => observer.observe(canvas));
  observer.observe(hero);
  addEventListener('resize', () => {
    previous = -1;
    // A new width can need another whole number for the pixels.
    if (stopped()) {
      if (reduced.matches) drawStill();
      else drawHero(time);
      drawAttempt();
      scenes.forEach((canvas,i) => drawStory(canvas,i+progress[i]));
    }
    request();
  });
  new MutationObserver(() => {
    previous = -1;
    // Clouds and stars have their own colours in the dark.
    if (reduced.matches) drawStill();
    else drawHero(time);
    request();
  }).observe(find('#theme'), { attributes: true });
  observer.observe(forest);
  addEventListener('scroll', request, { passive: true });
  document.addEventListener('visibilitychange', () => {
    last = 0;
    if (document.hidden) {
      cancelAnimationFrame(pending);
      pending = 0;
    } else request();
  });
  pause.onclick = () => {
    const paused = document.documentElement.classList.toggle('paused');
    pause.setAttribute('aria-pressed', paused);
    mark();
    last = 0;
    request();
  };
  reduced.onchange = () => {
    if (reduced.matches) {
      drawStill();
      tell(-1);
      forest.style.transform = '';
      lowered = 0;
      elapsed = 2;
      drawAttempt();
    }
    mark();
    previous = -1;
    request();
  };
  // Filled before it is shown, so that no screen reader reads it out by itself.
  select(0, false);
  display.hidden = false;
  if (reduced.matches) drawStill();
  else drawHero(0);
  pause.hidden = false;
  document.documentElement.classList.add('animated');
  drawStory(stage,0);
  scenes.forEach((canvas,i) => drawStory(canvas,i+.1));
})();
