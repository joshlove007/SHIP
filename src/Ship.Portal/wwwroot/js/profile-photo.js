// Profile photo editor: choose an image, crop it to a square with zoom and drag, then upload a JPEG of up to 512 px
// and a 96 px thumbnail to the portal. Everything happens in the browser; only the finished JPEGs are sent.

const MAX_SIDE = 512;
const MIN_SIDE = 96;
const THUMBNAIL_SIDE = 96;
const MAX_PHOTO_BYTES = 256 * 1024;
const MAX_THUMBNAIL_BYTES = 100 * 1024;
const MAX_FILE_BYTES = 30 * 1024 * 1024;
const MAX_ZOOM = 4;
const QUALITIES = [0.9, 0.84, 0.78, 0.7, 0.62, 0.54, 0.46];

export function create(elements, dotnet) {
  return new PhotoEditor(elements, dotnet);
}

class PhotoEditor {
  constructor({ input, drop, canvas, zoom }, dotnet) {
    this.input = input;
    this.drop = drop;
    this.canvas = canvas;
    this.zoomInput = zoom;
    this.dotnet = dotnet;
    this.context = canvas.getContext('2d');
    this.image = null;
    this.zoom = 1;
    this.centerX = 0;
    this.centerY = 0;
    this.pointers = new Map();
    this.pinch = null;
    this.events = new AbortController();

    const on = (target, type, handler, options) => target.addEventListener(type, handler, { signal: this.events.signal, ...options });
    on(input, 'change', () => {
      const file = input.files && input.files[0];
      input.value = '';
      if (file) {
        this.load(file);
      }
    });
    on(drop, 'dragover', event => {
      event.preventDefault();
      drop.classList.add('dragging');
    });
    on(drop, 'dragleave', () => drop.classList.remove('dragging'));
    on(drop, 'drop', event => {
      event.preventDefault();
      drop.classList.remove('dragging');
      const file = event.dataTransfer && event.dataTransfer.files[0];
      if (file) {
        this.load(file);
      }
    });
    on(zoom, 'input', () => this.setZoom(Number(zoom.value)));
    on(canvas, 'pointerdown', event => this.pointerDown(event));
    on(canvas, 'pointermove', event => this.pointerMove(event));
    on(canvas, 'pointerup', event => this.pointerUp(event));
    on(canvas, 'pointercancel', event => this.pointerUp(event));
    on(canvas, 'wheel', event => {
      if (this.image) {
        event.preventDefault();
        this.setZoom(this.zoom * Math.exp(-event.deltaY * 0.0015));
      }
    }, { passive: false });
    on(canvas, 'keydown', event => this.keyDown(event));
    this.resize = new ResizeObserver(() => this.draw());
    this.resize.observe(canvas);
  }

  async load(file) {
    if (!file.type.startsWith('image/')) {
      return this.fail("That file isn't an image. Choose a JPEG, PNG or WebP photo.");
    }

    if (file.size > MAX_FILE_BYTES) {
      return this.fail('That image is too large. Choose one under 30 MB.');
    }

    let image;
    try {
      image = await createImageBitmap(file, { imageOrientation: 'from-image' });
    } catch {
      return this.fail("That image couldn't be opened. Try a JPEG or PNG.");
    }

    if (Math.min(image.width, image.height) < MIN_SIDE) {
      image.close();
      return this.fail(`That image is too small. Choose one at least ${MIN_SIDE} pixels on each side.`);
    }

    if (this.image) {
      this.image.close();
    }

    this.image = image;
    this.zoom = 1;
    this.zoomInput.value = '1';
    this.centerX = image.width / 2;
    this.centerY = image.height / 2;
    await this.dotnet.invokeMethodAsync('OnImageLoaded');
    this.draw();
    this.canvas.focus({ preventScroll: true });
  }

  fail(message) {
    return this.dotnet.invokeMethodAsync('OnImageError', message);
  }

  /** Side of the visible square in image pixels. */
  get side() {
    return Math.min(this.image.width, this.image.height) / this.zoom;
  }

  setZoom(value) {
    if (!this.image) {
      return;
    }

    this.zoom = Math.min(MAX_ZOOM, Math.max(1, value));
    this.zoomInput.value = String(this.zoom);
    this.clamp();
    this.draw();
  }

  /** Moves the crop by a distance in CSS pixels on screen. */
  moveBy(dx, dy) {
    const imagePerCssPixel = this.side / this.canvas.clientWidth;
    this.centerX -= dx * imagePerCssPixel;
    this.centerY -= dy * imagePerCssPixel;
    this.clamp();
    this.draw();
  }

  clamp() {
    const half = this.side / 2;
    this.centerX = Math.min(this.image.width - half, Math.max(half, this.centerX));
    this.centerY = Math.min(this.image.height - half, Math.max(half, this.centerY));
  }

  pointerDown(event) {
    if (!this.image) {
      return;
    }

    this.canvas.setPointerCapture(event.pointerId);
    this.pointers.set(event.pointerId, { x: event.clientX, y: event.clientY });
    this.pinch = this.pointers.size === 2 ? { distance: this.distance(), zoom: this.zoom } : null;
  }

  pointerMove(event) {
    const last = this.pointers.get(event.pointerId);
    if (!last) {
      return;
    }

    const current = { x: event.clientX, y: event.clientY };
    this.pointers.set(event.pointerId, current);
    if (this.pinch && this.pointers.size === 2) {
      this.setZoom(this.pinch.zoom * (this.distance() / this.pinch.distance));
    } else if (this.pointers.size === 1) {
      this.moveBy(current.x - last.x, current.y - last.y);
    }
  }

  pointerUp(event) {
    this.pointers.delete(event.pointerId);
    this.pinch = null;
  }

  distance() {
    const [a, b] = [...this.pointers.values()];
    return Math.max(1, Math.hypot(a.x - b.x, a.y - b.y));
  }

  keyDown(event) {
    if (!this.image) {
      return;
    }

    const step = event.shiftKey ? 40 : 10;
    const actions = {
      ArrowLeft: () => this.moveBy(-step, 0),
      ArrowRight: () => this.moveBy(step, 0),
      ArrowUp: () => this.moveBy(0, -step),
      ArrowDown: () => this.moveBy(0, step),
      '+': () => this.setZoom(this.zoom * 1.1),
      '=': () => this.setZoom(this.zoom * 1.1),
      '-': () => this.setZoom(this.zoom / 1.1),
    };
    if (actions[event.key]) {
      event.preventDefault();
      actions[event.key]();
    }
  }

  draw() {
    const canvas = this.canvas;
    const size = Math.round(canvas.clientWidth * (window.devicePixelRatio || 1));
    if (!this.image || size === 0) {
      return;
    }

    if (canvas.width !== size || canvas.height !== size) {
      canvas.width = size;
      canvas.height = size;
    }

    const context = this.context;
    this.paint(context, size);
    // Most apps show the photo as a circle: dim the corners and outline the circle.
    context.save();
    context.fillStyle = 'rgba(15, 23, 42, 0.55)';
    context.beginPath();
    context.rect(0, 0, size, size);
    context.arc(size / 2, size / 2, size / 2, 0, Math.PI * 2);
    context.fill('evenodd');
    context.strokeStyle = 'rgba(255, 255, 255, 0.9)';
    context.lineWidth = Math.max(1, size / 160);
    context.beginPath();
    context.arc(size / 2, size / 2, size / 2 - context.lineWidth / 2, 0, Math.PI * 2);
    context.stroke();
    context.restore();
  }

  /** Draws the current crop onto a square of the given size, on white so transparent images don't turn black. */
  paint(context, size) {
    const side = this.side;
    context.imageSmoothingEnabled = true;
    context.imageSmoothingQuality = 'high';
    context.fillStyle = '#ffffff';
    context.fillRect(0, 0, size, size);
    context.drawImage(this.image, this.centerX - side / 2, this.centerY - side / 2, side, side, 0, 0, size, size);
  }

  /** The crop as a JPEG of the given size, at the best quality that fits under maxBytes, or null. */
  async encode(size, maxBytes) {
    const canvas = document.createElement('canvas');
    canvas.width = size;
    canvas.height = size;
    this.paint(canvas.getContext('2d'), size);
    for (const quality of QUALITIES) {
      const blob = await new Promise(resolve => canvas.toBlob(resolve, 'image/jpeg', quality));
      if (blob && blob.type === 'image/jpeg' && blob.size <= maxBytes) {
        return blob;
      }
    }

    return null;
  }

  /** Encodes and uploads the photo. Returns { ok, status, message } for the page to act on. */
  async upload(url, tokenField, token) {
    if (!this.image) {
      return { ok: false, status: 0, message: 'Choose a photo first.' };
    }

    // No upscaling: a small source stays small (but never below the thumbnail size). A very detailed photo that won't
    // fit at full size even at low quality is tried smaller.
    const side = Math.round(Math.min(MAX_SIDE, Math.max(MIN_SIDE, this.side)));
    let photo = null;
    for (const size of [side, 384, 256].filter(size => size <= side)) {
      photo = await this.encode(size, MAX_PHOTO_BYTES);
      if (photo) {
        break;
      }
    }

    const thumbnail = await this.encode(THUMBNAIL_SIDE, MAX_THUMBNAIL_BYTES);
    if (!photo || !thumbnail) {
      return { ok: false, status: 0, message: "This browser couldn't prepare the photo. Try another browser or picture." };
    }

    const form = new FormData();
    form.append(tokenField, token);
    form.append('photo', photo, 'photo.jpg');
    form.append('thumbnail', thumbnail, 'thumbnail.jpg');
    try {
      const response = await fetch(url, { method: 'POST', body: form, credentials: 'same-origin', headers: { Accept: 'application/json' } });
      let message = null;
      let saved = false;
      try {
        const answer = await response.json();
        message = answer.message || null;
        saved = answer.saved === true;
      } catch {
        // Not JSON (for example a proxy error page).
      }

      return { ok: response.ok, status: response.status, message, saved };
    } catch {
      return { ok: false, status: 0, message: "Couldn't reach SHIP. Check your connection and try again." };
    }
  }

  dispose() {
    this.events.abort();
    this.resize.disconnect();
    if (this.image) {
      this.image.close();
      this.image = null;
    }
  }
}
