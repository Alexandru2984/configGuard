const byte = () => Math.floor(Math.random() * 256);

/** An address from the range that is reserved for benchmarks. */
export const randomAddress = () => `198.18.${byte()}.${byte()}`;
