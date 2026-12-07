const events = [];
function setEvents(callback) {
    const next = callback(events);
    events.length = 0;
    events.push(...next);
}

const dispatch = (data) => {
    setEvents(prev => {
        const next = [data, ...prev];
        next.sort((a, b) => {
            if (b.timestamp !== a.timestamp) return b.timestamp - a.timestamp;
            return (b.id || 0) - (a.id || 0);
        });
        return next.slice(0, 50);
    });
};

dispatch({ id: 1, timestamp: 100 });
dispatch({ id: 2, timestamp: 300 });
dispatch({ id: 3, timestamp: 200 });

console.log(events.map(e => e.timestamp));
