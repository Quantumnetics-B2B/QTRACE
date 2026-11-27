import {QTraceLogger} from '../javascript/qtrace-logger.mjs';
const logger=new QTraceLogger({source:'local-example',service:'demo'});
logger.info('Local request completed',{duration_ms:42});
logger.warning('Example review event',{component:'declared-service'});
process.stdout.write(logger.toNDJSON());
