// All positions are in source pixels. Round once at the drawing boundary so
// the actor, props and background share the same grid at every viewport size.
(async () => {
  const find = selector => document.querySelector(selector);
  const sprites = {};
  for (const image of document.querySelectorAll('.island img')) {
    sprites[image.src.split('/').pop().split('.')[0]] = image;
  }
  for (const name of ['home', 'listed', 'unlisted']) {
    sprites[name] = new Image();
    sprites[name].src = 'assets/' + name + '.png';
  }
  await Promise.all(Object.values(sprites).map(image => image.decode()));

  const hero = find('.island canvas');
  const forest = find('.horizon div');
  const pause = find('#pause');
  const reduced = matchMedia('(prefers-reduced-motion: reduce)');
  const ink = '#282935', ivory = '#fff6cf', amber = '#ffb434', mint = '#8cf5bb';
  const { round, sin, cos, PI, abs, floor } = Math;
  const clamp = x => Math.min(1, Math.max(0, x));
  const phase = (t, start, end) => clamp((t - start) / (end - start));
  const ease = x => x * x * (3 - 2 * x);
  const arc = x => 4 * x * (1 - x);
  const dark = () => find('#theme').getAttribute('aria-pressed') === 'true';

  let pen;
  function begin(canvas) {
    pen = canvas.getContext('2d');
    pen.imageSmoothingEnabled = false;
    pen.clearRect(0, 0, canvas.width, canvas.height);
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
  function robot(x, y, { look = 0, blink = false, step = 0, lift = 0, shrug = false } = {}) {
    x = round(x);
    y = round(y);
    box(x + 1, y + 44, 42, 6, '#19392650');
    const part = (sx, sy, w, h, dx, dy) =>
      pen.drawImage(sprites.bot, sx, sy, w, h, x + round(dx), y + round(dy), w, h);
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
      box(x+dx+eye+look, y+dy+(blink ? 21 : 18), 3, blink ? 1 : 6, ivory);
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

  function drawHero(t) {
    begin(hero);
    const cycle = t * 2*PI/15;
    cloud(6 + 8*sin(cycle), 12 + cos(cycle));
    cloud(164 - 6*sin(cycle), 26, .65);
    stamp('yard', 0, 0);
    grove(.8*sin(cycle*3) + .36*sin(cycle*5));

    const out = phase(t, 3.5, 5.5);
    const back = phase(t, 8.2, 10.25);
    const walk = ease(out) - ease(back);
    const bump = arc(phase(t,5.5,5.98));
    const stride = sin(PI*6*(out+back));
    const working = t < 2.2 || t > 10.3 && t < 12.4 || t > 14.7;
    const shrug = t > 6.8 && t < 7.65;
    const recoil = ease(phase(t,5.55,6.25)) * (1 - ease(back));
    const x = 78 + 29*walk - 4*bump - 9*recoil;
    const y = 41 + 15*walk - 2*bump - 8*recoil;
    robot(x, y, {
      look: working ? -2 : t < 6.3 ? 2 : t < 8 ? 0 : -2,
      blink: [1.1,3.2,5.55,7.28,9.9,11.6,14.35].some(at => t >= at && t < at+.14),
      lift: working ? 2 + 2*sin(t*18) : t > 12.35 && t < 14 ? 5 : 0,
      step: 5*stride, shrug
    });
    terminal(t, working);
    if (t >= 2.3 && t < 3.4) bubble(108, 19, '?');
    if (t >= 5.54 && t < 6.5) bubble(142, 34 - 3*bump, '!');
    if (shrug) {
      for (const side of [-1,1]) {
        box(x+20+side*30,y+20,4,2,ink);
        box(x+20+side*32,y+24,3,2,ink);
      }
    }
    // A butterfly leads the agent to the rail, then flies on without it.
    if (t > 1.55 && t < 7) {
      const u = phase(t,1.55,7);
      const bx = 114 + u*93 + sin(t*4)*4;
      const by = 63 - 36*sin(PI*u) + 10*sin(3*t);
      const wing = sin(t*21) > 0 ? 5 : 3;
      for (const side of [-1,1]) {
        const wx = side < 0 ? bx-wing : bx;
        frame(wx,by-4,wing+1,5,'#b98bfb');
        box(wx+1,by-3,wing-1,1,'#fae3ff');
        box(bx+side*2,by+1,2,2,'#8057a9');
      }
      box(bx,by-2,1,5,ink);
    }
    if (t > 12.3 && t < 14.68) {
      const rise = ease(phase(t,12.3,12.9));
      const drop = ease(phase(t,14,14.68));
      const px = 92 + rise*26 - drop*7;
      const py = 78 - rise*13 + drop*20 - arc(rise)*12;
      pen.save();
      pen.beginPath();
      pen.rect(0,0,200,96);
      pen.clip();
      parcel(px,py + 12*drop);
      pen.restore();
      if (rise === 1 && !drop) {
        for (let i = 0; i < 4; i++) {
          const angle = i*PI/2+t;
          spark(px+11+20*cos(angle),py+8+16*sin(angle),2,ivory);
        }
      }
    }
    stamp('gate', 0, 0);
    if (working) box(65,88,6,1, sin(9*t)>0 ? mint : '#789497');
  }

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
    // Unpack the report from the parcel. The warning comes into view first.
    const h = round(54 * open);
    pen.save();
    pen.beginPath();
    pen.rect(166, 125-h, 54, h+6);
    pen.clip();
    const y = 125-h;
    frame(173,y,39,55,ivory);
    frame(170,y,45,6,'#e6b872');
    frame(177,y+9,31,10,'#ab4024');
    box(180,y+10,2,4,ivory);
    box(180,y+15,2,2,ivory);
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
    const chapter = Math.min(2, floor(position));
    const u = position - chapter;
    const arrival = chapter ? ease(phase(u,0,.1)) : 1;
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
    const reach = chapter === 2 ? ease(phase(u,.07,.25)) : 0;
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
      const inspect = ease(phase(u,.35,.46))*(1-ease(phase(u,.58,.67)));
      const move = ease(phase(u,.24,.35));
      const land = ease(phase(u,.71,.89));
      if (u > .08) {
        table(inspect);
        if (inspect < .2) {
          parcel(127+54*move+45*land,137-29*move-33*land-11*arc(move)-8*arc(land));
        }
      }
    }
  }

  const stage = find('.stage canvas');
  const chapters = [...document.querySelectorAll('.chapter')];
  const scenes = chapters.map(section => section.querySelector('canvas'));
  const story = find('.story');
  const mobile = matchMedia('(max-width: 880px), (max-height: 540px)');
  // Desktop progress is the viewport centre measured in chapters. Smaller
  // screens have their own stages, played from the side they enter from.
  const progress = [.1,.1,.1];
  const direction = [1,1,1];

  function highlight(position) {
    const review = chapters[2].querySelectorAll('code');
    review[0].classList.toggle('active', position >= 2.3 && position < 2.7);
    review[1].classList.toggle('active', position >= 2.7);
  }
  let previous = -1;

  function updateStory(dt) {
    if (mobile.matches) {
      scenes.forEach((canvas, i) => {
        if (!visible.has(canvas)) return;
        const rect = canvas.getBoundingClientRect();
        if (rect.top > innerHeight - rect.height*.3) return;
        const next = Math.max(.1, Math.min(.89, progress[i]+direction[i]*dt/5));
        drawStory(canvas,i+next);
        if (i === 2) highlight(i+next);
        if (progress[i] === next) return;
        progress[i] = next;
        request();
      });
    } else if (visible.has(stage)) {
      const bounds = story.getBoundingClientRect();
      const position = clamp((innerHeight/2-bounds.top)/bounds.height)*3;
      if (position === previous) return;
      previous = position;
      drawStory(stage,position);
      const active = Math.min(2, floor(position));
      chapters.forEach((section,i) => section.classList.toggle('current',i === active));
      highlight(position);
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
  display.hidden = false;

  const visible = new Set();
  let last = 0, time = 0, pending = 0;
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
      const offset = Math.min(scrollY * .04, 30);
      forest.style.transform = 'translateY(' + round(offset) + 'px)';
    }
    updateStory(dt);
    if (visible.has(game) && elapsed < 2) {
      elapsed += dt;
      drawAttempt();
      request();
    }
    if (visible.has(hero)) {
      time = (time + dt) % 15;
      drawHero(time);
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
  addEventListener('resize', request);
  new MutationObserver(() => {
    previous = -1;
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
    last = 0;
    request();
  };
  reduced.onchange = () => {
    if (reduced.matches) {
      drawHero(0);
      forest.style.transform = '';
      elapsed = 2;
      drawAttempt();
    }
    previous = -1;
    request();
  };
  select(0, false);
  drawStory(stage,0);
  scenes.forEach((canvas,i) => drawStory(canvas,i+.1));
  drawHero(0);
  pause.hidden = false;
  document.documentElement.classList.add('animated');
})();
