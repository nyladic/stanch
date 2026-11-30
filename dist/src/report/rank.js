/** A bare or schema-qualified SQL name, such as `orders` or `public."orders"`. */
const RANK_TABLE_NAME = /^[\w$"]+(?:\.[\w$"]+)?$/;
export const isTableName = (resource) => RANK_TABLE_NAME.test(resource);
